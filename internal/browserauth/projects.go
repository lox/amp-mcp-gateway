package browserauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/oauth2"
)

// AmpNames contains display-only labels keyed by verified Amp IDs. The IDs
// remain the authority; a renamed project or thread only changes its label.
type AmpNames struct {
	Projects map[string]ProjectLabel
	Threads  map[string]string
}

// ProjectLabel is one project's display name and, for workspace projects,
// its owning workspace.
type ProjectLabel struct {
	Name, WorkspaceID, WorkspaceName string
}

// Project returns the namespace/name label for an exact project ID.
func (n AmpNames) Project(project string) string {
	return n.Projects[project].Name
}

// Workspace returns the workspace name only when the project is owned by
// exactly that workspace.
func (n AmpNames) Workspace(project, workspace string) string {
	p := n.Projects[project]
	if workspace == "" || p.WorkspaceID != workspace {
		return ""
	}
	return p.WorkspaceName
}

// Thread returns the title for an exact thread ID. Thread owners, including
// their agents, can rename threads, so callers must show the verified ID too.
func (n AmpNames) Thread(thread string) string {
	return n.Threads[thread]
}

// errNotFound marks an ID Amp will not resolve for this user, such as a
// thread outside the workspace. Callers may cache it like a successful lookup.
var errNotFound = errors.New("not found")

// IsNotFound reports whether a lookup failed because Amp has no visible record.
func IsNotFound(err error) bool { return errors.Is(err, errNotFound) }

// LookupProject reads one project by ID with a delegated amp.api:projects:read
// token. Amp returns workspace projects and the user's own personal projects.
func (a *Auth) LookupProject(ctx context.Context, token *oauth2.Token, id string) (ProjectLabel, error) {
	var p struct {
		ID, Namespace, Name string
		Owner               struct{ ID, Name, Type string }
	}
	if err := a.apiGet(ctx, token, "/projects/"+url.PathEscape(id), &p); err != nil {
		return ProjectLabel{}, err
	}
	if p.ID != id || p.Namespace == "" || p.Name == "" {
		return ProjectLabel{}, errors.New("invalid project response")
	}
	label := ProjectLabel{Name: p.Namespace + "/" + p.Name}
	if p.Owner.Type == "workspace" {
		label.WorkspaceID, label.WorkspaceName = p.Owner.ID, p.Owner.Name
	}
	return label, nil
}

// LookupThreadTitle reads one thread's title by ID. The title needs
// amp.api:threads.contents:read; without it Amp omits the field.
func (a *Auth) LookupThreadTitle(ctx context.Context, token *oauth2.Token, id string) (string, error) {
	var t struct{ ID, Title string }
	if err := a.apiGet(ctx, token, "/threads/"+url.PathEscape(id)+"/metadata", &t); err != nil {
		return "", err
	}
	if t.ID != id {
		return "", errors.New("invalid thread response")
	}
	return t.Title, nil
}

func (a *Auth) apiGet(ctx context.Context, token *oauth2.Token, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(a.actorURL, "/actor")+path, nil)
	if err != nil {
		return errors.New("invalid Amp API endpoint")
	}
	token.SetAuthHeader(req)
	req.Header.Set("Accept", "application/json")
	res, err := a.client.Do(req)
	if err != nil {
		return errors.New("Amp API unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, (64<<10)+1))
	if err != nil || len(body) > 64<<10 || res.StatusCode != http.StatusOK || json.Unmarshal(body, out) != nil {
		return errors.New("Amp API unavailable")
	}
	return nil
}

// PostThreadMessage sends one user message to the token owner's own orb
// thread with amp.api:threads:write, in a single attempt. Amp rejects other
// users' threads, shared threads and non-orb threads. The error never
// contains the response body.
func (a *Auth) PostThreadMessage(ctx context.Context, token *oauth2.Token, thread, message string) error {
	body, err := json.Marshal(map[string]string{"message": message})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(a.actorURL, "/actor")+"/threads/"+url.PathEscape(thread)+"/messages", bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid Amp API endpoint")
	}
	token.SetAuthHeader(req)
	req.Header.Set("Content-Type", "application/json")
	res, err := a.client.Do(req)
	if err != nil {
		return errors.New("Amp API unavailable")
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode != http.StatusAccepted {
		return fmt.Errorf("Amp API returned HTTP %d", res.StatusCode)
	}
	return nil
}

// RefreshToken performs one refresh attempt. The caller must serialize and
// durably retire the old refresh token first, then persist the returned token.
func (a *Auth) RefreshToken(ctx context.Context, token *oauth2.Token) (*oauth2.Token, error) {
	config := a.oauth
	// Amp advertises client_secret_post. Explicit auth avoids the library's
	// discovery retry on an ambiguous token endpoint failure.
	config.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	ctx = context.WithValue(ctx, oauth2.HTTPClient, a.client)
	updated, err := config.TokenSource(ctx, token).Token()
	if err != nil {
		return nil, errors.New("Amp token refresh failed; sign in again")
	}
	return updated, nil
}
