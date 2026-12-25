package k8spspprivileged

import future.keywords.in
import data.lib.collections

violation[{"msg": msg, "details": {}}] {
    some c in input.review.object.spec.containers
    c.securityContext.privileged
    not data.lib.collections.contains(input.parameters.exempt, c.name)
    not data.lib.collections["contains_all"](input.parameters.trusted, [c.name])
    msg := sprintf("Privileged container is not allowed: %v, securityContext: %v", [c.name, c.securityContext])
}
