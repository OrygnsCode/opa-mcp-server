package envoy.authz

import rego.v1

import input.attributes.request.http as http_request

default allow := {"allowed": false, "http_status": 403, "body": "denied"}

allow := {"allowed": true, "headers": {"x-user": claims.sub}} if {
	token_valid
	action_allowed
}

public_paths := {"/healthz", "/metrics"}

allow := {"allowed": true} if http_request.path in public_paths

bearer_token := t if {
	v := http_request.headers.authorization
	startswith(v, "Bearer ")
	t := substring(v, count("Bearer "), -1)
}

claims := payload if {
	[_, payload, _] := io.jwt.decode(bearer_token)
}

token_valid if {
	io.jwt.verify_hs256(bearer_token, data.jwt.secret)
	claims.iss == "https://issuer.example"
	claims.aud == "orders-api"
	claims.exp > input.now
}

path_parts := split(trim(http_request.path, "/"), "/")

action_allowed if {
	http_request.method == "GET"
	path_parts == ["orders"]
	"orders:read" in claims.scopes
}

action_allowed if {
	http_request.method == "GET"
	path_parts = ["orders", owner]
	owner == claims.sub
}

action_allowed if {
	http_request.method in {"POST", "PUT", "DELETE"}
	path_parts[0] == "orders"
	"orders:write" in claims.scopes
}

action_allowed if {
	some role in claims.roles
	some rule in data.role_rules[role]
	http_request.method in rule.methods
	glob.match(rule.path, ["/"], http_request.path)
}
