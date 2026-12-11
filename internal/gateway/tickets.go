package gateway

import (
	"crypto/rand"
	"time"
)

// maxTickets caps each kind of in-memory review: tool-permission drafts, policy
// proposals and integration proposals. commitCatalogue clears all three after
// every successful save, because each is bound to the catalogue it was made from.
const maxTickets = 32

type expiring interface{ expiry() time.Time }

func (d toolDraft) expiry() time.Time           { return d.Expires }
func (p policyProposal) expiry() time.Time      { return p.Expires }
func (p integrationProposal) expiry() time.Time { return p.Expires }

// addTicket stores v under a new random ticket after dropping expired entries
// and those replaced reports. It returns false when maxTickets remain. Callers
// hold g.mu.
func addTicket[T expiring](tickets *map[string]T, v T, replaced func(T) bool) (string, bool) {
	if *tickets == nil {
		*tickets = map[string]T{}
	}
	now := time.Now()
	for ticket, old := range *tickets {
		if now.After(old.expiry()) || replaced != nil && replaced(old) {
			delete(*tickets, ticket)
		}
	}
	if len(*tickets) >= maxTickets {
		return "", false
	}
	ticket := rand.Text()
	(*tickets)[ticket] = v
	return ticket, true
}
