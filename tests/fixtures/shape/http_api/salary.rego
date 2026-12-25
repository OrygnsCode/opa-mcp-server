package httpapi.authz

import rego.v1

default allow := false

allow if {
	input.method == "GET"
	input.path == ["finance", "salary", token.payload.sub]
}

allow if {
	some username
	input.method == "GET"
	input.path = ["finance", "salary", username]
	token.payload.sub == data.managers[username]
}

allow if {
	input.path[0] == "public"
	to_number(object.get(input.headers, "content-length", "0")) < 1024
}

token := {"payload": payload} if [_, payload, _] := io.jwt.decode(input.token)

decision := {"allow": allow, "reason": reason}

reason := "ok" if {
	allow
} else := sprintf("%s %s refused", [input.method, concat("/", input.path)])
