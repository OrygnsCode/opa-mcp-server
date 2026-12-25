package kubernetes.admission

import rego.v1

import data.lib.workloads

trusted_registries := {"registry.corp.example/", "gcr.io/distroless/"}

default allow := false

allow if count(deny) == 0

deny contains msg if {
	not exempt
	some c in workloads.containers
	c.securityContext.privileged == true
	msg := sprintf("container %q must not be privileged", [c.name])
}

deny contains msg if {
	not exempt
	some c in workloads.containers
	not trusted(c.image)
	msg := sprintf("container %q uses untrusted image %q", [c.name, c.image])
}

deny contains msg if {
	not exempt
	some c in workloads.containers
	not c.resources.limits.memory
	msg := sprintf("container %q has no memory limit", [c.name])
}

deny contains msg if {
	not exempt
	some c in workloads.containers
	extra := workloads.added_capabilities(c) - {cap | some cap in data.allowed_capabilities}
	count(extra) > 0
	msg := sprintf("container %q adds capabilities %v", [c.name, extra])
}

deny contains msg if {
	not exempt
	some volume in workloads.pod_spec.volumes
	volume.hostPath
	some c in workloads.containers
	some mount in c.volumeMounts
	mount.name == volume.name
	not mount.readOnly
	msg := sprintf("container %q mounts %q writable", [c.name, volume.hostPath.path])
}

deny contains "replicas must be at least 2" if {
	input.request.kind.kind == "Deployment"
	input.request.object.spec.replicas < 2
}

trusted(image) if {
	some prefix in trusted_registries
	startswith(image, prefix)
}
