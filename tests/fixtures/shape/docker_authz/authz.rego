package docker.authz

import rego.v1

import input.Body.HostConfig as host

default allow := false

allow if {
	not privileged
	not writable_root
	not network_none_required
}

privileged if host.Privileged == true

writable_root if {
	some bind in host.Binds
	parts := split(bind, ":")
	parts[0] == "/"
	not parts[2] == "ro"
}

network_none_required if {
	input.Headers["Authz-User"] in {"guest", "ci"}
	host.NetworkMode != "none"
}

allow if data.users[user_id].readOnly == false

user_id := input.Headers["Authz-User"]
