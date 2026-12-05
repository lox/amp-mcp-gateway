package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"ampcode.com/lox/amp-mcp-gateway/internal/jsintegration"
	"ampcode.com/lox/amp-mcp-gateway/internal/jsruntime"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type operationContext struct {
	id, binding string
}

// WithOperation attaches the claimed ledger ID and expected artifact binding
// for broker execution. Only the worker supplies this; neither arguments nor
// JavaScript can choose a parent or authority.
func WithOperation(ctx context.Context, id, expectedBinding string) context.Context {
	return context.WithValue(ctx, operationContext{}, operationContext{id: id, binding: expectedBinding})
}

type attemptStore interface {
	BeginHTTPAttempt(context.Context, string, json.RawMessage) (int, error)
	CompleteHTTPAttempt(context.Context, string, int, json.RawMessage) error
}

var javascriptEngine = sync.OnceValues(func() (*jsruntime.Engine, error) { return jsruntime.New(context.Background()) })

// Fresh connections prevent net/http's transparent retry on a reused socket,
// even for GET. Do not add idempotency keys or replay bodies automatically.
var javascriptTransport http.RoundTripper = func() *http.Transport {
	t := publicTransport.(boundedPublicTransport).transport.(*http.Transport).Clone()
	t.DisableKeepAlives = true
	t.MaxResponseHeaderBytes = 16 << 10
	return t
}()

type httpRequest struct {
	Method       string            `json:"method"`
	Path         string            `json:"path"`
	Query        map[string]string `json:"query,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Form         map[string]string `json:"form,omitempty"`
	Body         json.RawMessage   `json:"body,omitempty"`
	ResponseType string            `json:"responseType,omitempty"`
}

func (m *Manager) callJavaScript(ctx context.Context, c *managedConnection, name string, args map[string]any) (*mcp.CallToolResult, error) {
	dispatched := false
	result, err := m.runJavaScript(ctx, c, name, args, &dispatched)
	if err == nil {
		return result, nil
	}
	if dispatched {
		return nil, errors.New("JavaScript operation has no reliable final outcome")
	}
	// Known local failures are failed, not ambiguous upstream effects. Guest and
	// provider diagnostics are deliberately not surfaced through ordinary logs.
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "JavaScript operation failed before HTTP dispatch."}}}, nil
}

func (m *Manager) runJavaScript(ctx context.Context, c *managedConnection, name string, args map[string]any, dispatched *bool) (*mcp.CallToolResult, error) {
	definition := c.config.JavaScript
	var tool *jsintegration.Tool
	for _, t := range definition.Tools {
		if t.Name == name {
			tool = &t
			break
		}
	}
	if tool == nil {
		return nil, errors.New("unknown JavaScript tool")
	}
	token := c.config.bearerToken()
	if token == "" || len(token) > 16<<10 || strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("invalid JavaScript credential")
	}
	op, _ := ctx.Value(operationContext{}).(operationContext)
	binding := definition.Binding(token)
	if binding != op.binding {
		return nil, errors.New("JavaScript authority changed")
	}
	journal, ok := m.store.(attemptStore)
	if !ok {
		return nil, errors.New("HTTP journal unavailable")
	}
	parent := op.id
	if parent == "" {
		return nil, errors.New("claimed operation required")
	}
	input, err := json.Marshal(args)
	if err != nil || len(input) > jsruntime.MaxInput {
		return nil, errors.New("invalid JavaScript arguments")
	}
	schema, err := jsintegration.CompileSchema(tool.InputSchema)
	if err != nil {
		return nil, err
	}
	if err := schema.Validate(args); err != nil {
		return nil, err
	}
	outputSchema, err := jsintegration.CompileSchema(tool.OutputSchema)
	if err != nil {
		return nil, err
	}
	engine, err := javascriptEngine()
	if err != nil {
		return nil, err
	}
	calls, total := 0, 0
	output, err := engine.Run(ctx, definition.Source, tool.Handler, input, func(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
		current, ok := m.connection(c.config.ID)
		if !ok || current != c || definition.Binding(c.config.bearerToken()) != binding {
			return nil, errors.New("JavaScript authority changed")
		}
		var request httpRequest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&request); err != nil {
			return nil, errors.New("invalid HTTP request")
		}
		if !jsintegration.ValidPath(request.Path) {
			return nil, errors.New("invalid HTTP path")
		}
		switch request.ResponseType {
		case "", "json", "text":
		default:
			return nil, errors.New("invalid HTTP response type")
		}
		if len(request.Body) > 0 && request.Form != nil {
			return nil, errors.New("HTTP request cannot specify both body and form")
		}
		if (request.Method == "GET" || request.Method == "HEAD") && (len(request.Body) > 0 || request.Form != nil) {
			return nil, errors.New("HTTP request body not allowed for method")
		}
		if definition.Auth != nil && definition.Auth.Form != "" && request.Form == nil {
			return nil, errors.New("HTTP form body required for form authentication")
		}
		seenParams := make(map[string]bool, len(request.Query)+len(request.Form))
		checkParams := func(params map[string]string) error {
			for k, v := range params {
				if k == "" || strings.ContainsRune(k, 0) || strings.ContainsRune(v, 0) {
					return errors.New("invalid HTTP parameter")
				}
				lower := strings.ToLower(k)
				if seenParams[lower] || (definition.Auth != nil && definition.Auth.Form != "" && lower == strings.ToLower(definition.Auth.Form)) {
					return errors.New("duplicate or reserved HTTP parameter")
				}
				seenParams[lower] = true
			}
			return nil
		}
		if err := checkParams(request.Query); err != nil {
			return nil, err
		}
		if err := checkParams(request.Form); err != nil {
			return nil, err
		}
		params := request.Query
		if request.Form != nil {
			params = request.Form
		}
		allowed := false
		for _, grant := range tool.HTTP {
			if grant.Method != request.Method || grant.Path != request.Path {
				continue
			}
			match := true
			for k, want := range grant.Params {
				if got, ok := params[k]; !ok || got != want {
					match = false
					break
				}
			}
			if match {
				allowed = true
				break
			}
		}
		if !allowed || calls >= 10 {
			return nil, errors.New("HTTP capability denied")
		}
		query := url.Values{}
		for k, v := range request.Query {
			query.Set(k, v)
		}
		endpoint := definition.Origin + request.Path
		if len(query) > 0 {
			endpoint += "?" + query.Encode()
		}
		callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(callCtx, request.Method, endpoint, bytes.NewReader(request.Body))
		if err != nil {
			return nil, err
		}
		seenHeaders := make(map[string]bool, len(request.Headers))
		for k, v := range request.Headers {
			canonical := http.CanonicalHeaderKey(k)
			switch canonical {
			case "Accept", "Content-Type":
			default:
				return nil, errors.New("HTTP header denied")
			}
			if seenHeaders[canonical] || strings.ContainsAny(v, "\r\n") {
				return nil, errors.New("invalid HTTP header")
			}
			seenHeaders[canonical] = true
			req.Header.Set(canonical, v)
		}
		if request.Form != nil {
			if ct := req.Header.Get("Content-Type"); ct != "" && ct != "application/x-www-form-urlencoded" {
				return nil, errors.New("conflicting HTTP form Content-Type")
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else if len(request.Body) > 0 {
			if req.Header.Get("Content-Type") == "" {
				req.Header.Set("Content-Type", "application/json")
			}
			mediaType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
			if err != nil || (mediaType != "application/json" && !(strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))) {
				return nil, errors.New("HTTP body requires a JSON Content-Type; use form for form encoding")
			}
		}
		var headers map[string]string
		if len(req.Header) > 0 {
			headers = make(map[string]string, len(req.Header))
			for k := range req.Header {
				headers[k] = req.Header.Get(k)
			}
		}
		sanitized, err := json.Marshal(struct {
			Method  string            `json:"method"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers,omitempty"`
			Form    map[string]string `json:"form,omitempty"`
			Body    json.RawMessage   `json:"body,omitempty"`
		}{
			Method:  req.Method,
			URL:     req.URL.String(),
			Headers: headers,
			Form:    request.Form,
			Body:    request.Body,
		})
		if err != nil || len(sanitized) > jsruntime.MaxInput {
			return nil, errors.New("HTTP request exceeds limit")
		}
		var encodedForm string
		if request.Form != nil {
			form := make(url.Values, len(request.Form)+1)
			for k, v := range request.Form {
				form.Set(k, v)
			}
			if definition.Auth != nil && definition.Auth.Form != "" {
				form.Set(definition.Auth.Form, token)
			}
			encodedForm = form.Encode()
			if len(encodedForm) > 256<<10 {
				return nil, errors.New("HTTP form exceeds limit")
			}
		}
		total += max(len(sanitized), len(encodedForm))
		if total > 4<<20 {
			return nil, errors.New("aggregate HTTP limit exceeded")
		}
		seq, err := journal.BeginHTTPAttempt(ctx, parent, sanitized)
		if err != nil {
			return nil, err
		}
		calls++
		*dispatched = true
		if request.Form != nil {
			req.Body = io.NopCloser(strings.NewReader(encodedForm))
			req.ContentLength = int64(len(encodedForm))
		}
		switch {
		case definition.Auth == nil:
			req.Header.Set("Authorization", "Bearer "+token)
		case definition.Auth.Header != "":
			req.Header.Set(http.CanonicalHeaderKey(definition.Auth.Header), token)
		}
		client := http.Client{Transport: javascriptTransport, CheckRedirect: rejectRedirect}
		response, err := client.Do(req)
		if err != nil {
			if response != nil && response.Body != nil {
				response.Body.Close()
			}
			return nil, errors.New("HTTP transport outcome uncertain")
		}
		defer response.Body.Close()
		b, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if err != nil || len(b) > 1<<20 {
			return nil, errors.New("invalid or oversized HTTP response")
		}
		total += len(b)
		if total > 4<<20 {
			return nil, errors.New("aggregate HTTP limit exceeded")
		}
		var envelope json.RawMessage
		if request.ResponseType == "text" {
			if !utf8.Valid(b) {
				return nil, errors.New("HTTP text response must be valid UTF-8")
			}
			var encoded bytes.Buffer
			encoder := json.NewEncoder(&encoded)
			encoder.SetEscapeHTML(false)
			err = encoder.Encode(struct {
				Status int    `json:"status"`
				Text   string `json:"text"`
			}{response.StatusCode, string(b)})
			envelope = encoded.Bytes()
		} else {
			var body any
			if len(b) > 0 {
				// Keep numbers exact in the journal; the runtime rejects ones the guest would round.
				dec := json.NewDecoder(bytes.NewReader(b))
				dec.UseNumber()
				if err := dec.Decode(&body); err != nil || dec.Decode(&struct{}{}) != io.EOF {
					return nil, errors.New("HTTP response is not JSON")
				}
			}
			envelope, err = json.Marshal(struct {
				Status int `json:"status"`
				Body   any `json:"body"`
			}{response.StatusCode, body})
		}
		if err != nil {
			return nil, err
		}
		if err := journal.CompleteHTTPAttempt(ctx, parent, seq, envelope); err != nil {
			return nil, err
		}
		return envelope, nil
	})
	if err != nil {
		return nil, err
	}
	var value any
	if err := json.Unmarshal(output, &value); err != nil {
		return nil, err
	}
	if err := outputSchema.Validate(value); err != nil {
		return nil, errors.New("JavaScript output schema mismatch")
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(output)}}}, nil
}
