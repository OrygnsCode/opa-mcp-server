package app.authz

import rego.v1

import data.rbac
import data.app.mfa

# Entry point. Everything is denied unless RBAC grants it and the session is strong enough.
default allow := false

allow if {
	rbac.allow
	mfa.satisfied
	not session_expired
}

session_expired if {
	input.session.issued_at + (data.config.session_ttl_seconds * 1000000000) < input.now_ns
}

reasons contains "rbac: no role grants this permission" if not rbac.allow

reasons contains "mfa: step-up required" if not mfa.satisfied

reasons contains "session: expired" if session_expired
