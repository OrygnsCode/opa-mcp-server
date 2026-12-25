package rbac

import rego.v1

default allow := false

allow if {
	some role in user_roles
	some grant in data.role_grants[role]
	grant.action == input.action
	grant.resource == input.resource.type
	scope_ok(grant)
}

user_roles contains role if {
	some binding in data.bindings
	binding.subject == input.user.id
	some role in binding.roles
}

user_roles contains role if {
	some group in input.user.groups
	some binding in data.group_bindings
	binding.group == group
	some role in binding.roles
}

scope_ok(grant) if grant.scope == "any"

scope_ok(grant) if {
	grant.scope == "own"
	input.resource.owner == input.user.id
}

scope_ok(grant) if {
	grant.scope == "team"
	input.resource.team in input.user.teams
}
