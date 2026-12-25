package lib.workloads

import rego.v1

import input.request.object as object

pod_spec := object.spec if input.request.kind.kind == "Pod"

pod_spec := object.spec.template.spec if input.request.kind.kind in {"Deployment", "StatefulSet"}

pod_spec := object.spec.jobTemplate.spec.template.spec if input.request.kind.kind == "CronJob"

containers contains c if some c in pod_spec.containers

containers contains c if some c in pod_spec.initContainers

added_capabilities(container) := {cap | some cap in container.securityContext.capabilities.add}
