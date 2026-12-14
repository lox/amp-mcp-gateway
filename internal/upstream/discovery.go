package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"
)

var ErrOAuthClientIDRequired = errors.New("this provider does not support dynamic client registration; enter an existing OAuth client ID and register the callback URL below, or choose Bearer token if the provider issued one")

// Stop the SDK at the first challenge, before any sign-in or retry.
type anonymousProbe struct{}

func (anonymousProbe) TokenSource(context.Context) (oauth2.TokenSource, error) { return nil, nil }

type authChallenge struct{ headers []string }

func (*authChallenge) Error() string { return "authentication required" }

func (anonymousProbe) Authorize(_ context.Context, _ *http.Request, res *http.Response) error {
	res.Body.Close()
	return &authChallenge{res.Header.Values("WWW-Authenticate")}
}

// DetectAuthentication suggests a method without registering a client or using
// credentials. An empty result requires an explicit choice on the settings page.
func DetectAuthentication(ctx context.Context, c Connection) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	h := oauthHTTPClient(c)
	client := mcp.NewClient(&mcp.Implementation{Name: "amp-mcp-gateway", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: c.URL, HTTPClient: h, OAuthHandler: anonymousProbe{}, MaxRetries: -1, DisableStandaloneSSE: true,
	}, nil)
	if err == nil {
		defer session.Close()
		if _, err = session.ListTools(ctx, nil); err == nil {
			return "none"
		}
	}
	var challenge *authChallenge
	if !errors.As(err, &challenge) {
		return ""
	}
	if _, err := oauthMetadata(ctx, c.URL, h, c.PublicOnly, challenge.headers); err == nil {
		return "oauth"
	}
	challenges, _ := oauthex.ParseWWWAuthenticate(challenge.headers)
	for _, ch := range challenges {
		if ch.Scheme == "bearer" && ch.Params["resource_metadata"] == "" {
			return "bearer"
		}
	}
	return ""
}

// DiscoverOAuth uses MCP metadata and optionally registers a public OAuth client.
// User-supplied credentials are sent only to the discovered authorization server.
func DiscoverOAuth(ctx context.Context, endpoint, callback, clientID, secret string) (*OAuthConfig, error) {
	if err := ValidatePublicURL(endpoint); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	h := oauthHTTPClient(Connection{PublicOnly: true})
	return discoverOAuth(ctx, endpoint, callback, clientID, secret, h, true)
}

type oauthServer struct {
	config       OAuthConfig
	registration string
	google       bool
}

func oauthMetadata(ctx context.Context, endpoint string, h *http.Client, publicOnly bool, headers []string) (*oauthServer, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, errors.New("invalid MCP URL")
	}
	origin := u.Scheme + "://" + u.Host
	resourceEndpoint := endpoint
	if u.EscapedPath() == "/" && u.RawQuery == "" {
		resourceEndpoint = origin
	}
	type metadataCandidate struct {
		url, resource string
	}
	metadataURLs := []metadataCandidate{}
	advertised := false
	scopes := []string{}
	if len(headers) > 0 {
		challenges, _ := oauthex.ParseWWWAuthenticate(headers)
		for _, c := range challenges {
			if c.Scheme == "bearer" {
				if raw := c.Params["resource_metadata"]; raw != "" {
					metadataURLs = append(metadataURLs, metadataCandidate{raw, resourceEndpoint})
					advertised = true
				}
				scopes = strings.Fields(c.Params["scope"])
				break
			}
		}
	}
	// Preserve endpoint-scoped metadata at the root, then try origin-scoped
	// metadata. Each candidate still requires an exact resource match.
	metadataURLs = append(metadataURLs,
		metadataCandidate{origin + "/.well-known/oauth-protected-resource" + u.EscapedPath(), resourceEndpoint},
		metadataCandidate{origin + "/.well-known/oauth-protected-resource", resourceEndpoint},
		metadataCandidate{origin + "/.well-known/oauth-protected-resource", origin},
		// An empty path and "/" name the same origin (RFC 3986 section 6.2.3).
		metadataCandidate{origin + "/.well-known/oauth-protected-resource", origin + "/"},
	)
	var prm *oauthex.ProtectedResourceMetadata
	for _, candidate := range metadataURLs {
		prm, err = oauthex.GetProtectedResourceMetadata(ctx, candidate.url, candidate.resource, h)
		if err == nil && prm != nil {
			break
		}
		if advertised {
			return nil, errors.New("advertised OAuth resource metadata is invalid or unavailable")
		}
	}
	issuer, resource := origin, resourceEndpoint
	if prm != nil {
		if len(prm.AuthorizationServers) == 0 {
			return nil, errors.New("MCP metadata lists no authorization server")
		}
		issuer, resource = prm.AuthorizationServers[0], prm.Resource
		if len(scopes) == 0 {
			scopes = prm.ScopesSupported
		}
	}
	meta, err := auth.GetAuthServerMetadata(ctx, issuer, h)
	if err != nil || meta == nil {
		return nil, errors.New("OAuth metadata unavailable; use a bearer token or ask the provider for MCP OAuth support")
	}
	if !slices.Contains(meta.CodeChallengeMethodsSupported, "S256") {
		return nil, errors.New("OAuth server must support PKCE S256")
	}
	if publicOnly {
		if err := ValidatePublicURL(meta.AuthorizationEndpoint); err != nil {
			return nil, fmt.Errorf("OAuth authorization endpoint: %w", err)
		}
		if err := ValidatePublicURL(meta.TokenEndpoint); err != nil {
			return nil, fmt.Errorf("OAuth token endpoint: %w", err)
		}
	}
	google := (issuer == "https://accounts.google.com" || issuer == "https://accounts.google.com/") && googleOAuthEndpoints(meta.AuthorizationEndpoint, meta.TokenEndpoint)
	if len(scopes) == 0 {
		scopes = meta.ScopesSupported
	}
	return &oauthServer{
		config:       OAuthConfig{AuthURL: meta.AuthorizationEndpoint, TokenURL: meta.TokenEndpoint, Scopes: scopes, Resource: resource},
		registration: meta.RegistrationEndpoint, google: google,
	}, nil
}

func discoverOAuth(ctx context.Context, endpoint, callback, clientID, secret string, h *http.Client, publicOnly bool) (*OAuthConfig, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	var headers []string
	if res, err := h.Do(req); err == nil {
		res.Body.Close()
		headers = res.Header.Values("WWW-Authenticate")
	}
	server, err := oauthMetadata(ctx, endpoint, h, publicOnly, headers)
	if err != nil {
		return nil, err
	}
	o := &server.config
	o.ClientID, o.ClientSecret = clientID, secret
	if clientID == "" {
		if server.registration == "" {
			return nil, ErrOAuthClientIDRequired
		}
		registered, err := oauthex.RegisterClient(ctx, server.registration, &oauthex.ClientRegistrationMetadata{
			RedirectURIs: []string{callback}, ClientName: "amp-mcp-gateway", TokenEndpointAuthMethod: "none",
			GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, Scope: strings.Join(o.Scopes, " "),
		}, h)
		if err != nil {
			return nil, errors.New("OAuth client registration failed; try an existing client ID")
		}
		if registered.ClientSecret != "" && !registered.ClientSecretExpiresAt.IsZero() {
			return nil, errors.New("expiring OAuth client secrets are not supported; use a non-expiring registered client")
		}
		o.ClientID, o.ClientSecret = registered.ClientID, registered.ClientSecret
		switch registered.TokenEndpointAuthMethod {
		case "none", "client_secret_post":
			o.AuthStyle = oauth2.AuthStyleInParams
		case "", "client_secret_basic":
			o.AuthStyle = oauth2.AuthStyleInHeader
		default:
			return nil, errors.New("OAuth client authentication method is unsupported")
		}
	} else if secret == "" || server.google {
		o.AuthStyle = oauth2.AuthStyleInParams
	}
	if o.ClientID == "" {
		return nil, errors.New("OAuth registration returned no client ID")
	}
	return o, nil
}
