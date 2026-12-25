package access

import rego.v2

allow if {
	input.user.active and not blocked(input.user.name)
	input.resource.public or input.user.role == "admin" or member
}

member if {
	some team in input.user.teams
	team == input.resource.team
}

blocked(name) if name in data.blocklist

allow if not { input.maintenance; input.user.role != "operator" }
