package store

// Keys for records in the tokens table, which every package shares. Each
// record is encrypted with its key as associated data, so a stored key can
// never be renamed. OAuth grants use credentialKey and are reached only
// through LoadCredential, SaveCredential and Reauthorize.
const (
	// KeyAccountIdentity holds the Amp user ID a database belongs to.
	KeyAccountIdentity = "account-identity"
	// KeyAccountRegistry, in the primary database only, lists linked accounts.
	KeyAccountRegistry = "accounts"
	// KeyAccountProvisioning, in the primary database only, holds the Amp user
	// whose account is being created.
	KeyAccountProvisioning = "account-provisioning"
	// KeyAmpAPIToken holds the owner's Amp API OAuth token.
	KeyAmpAPIToken = "amp-api-oauth/v1"
	// KeyReviewsConfig and KeyReviewsPending hold the Reviews integration.
	KeyReviewsConfig  = "reviews/config/v1"
	KeyReviewsPending = "reviews/pending/v1"
)

// JavaScriptInstallationKey holds the generation of a statically configured
// JavaScript connection. Connection IDs are at most 60 characters, so these
// keys never take the shape of a credentialKey.
func JavaScriptInstallationKey(connection string) string {
	return "javascript-installation:" + connection
}
