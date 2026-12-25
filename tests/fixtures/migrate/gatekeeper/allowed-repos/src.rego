package k8sallowedrepos

import data.lib.collections.contains as has
import data.lib.exempt_container.is_exempt

violation[{"msg": msg}] {
  container := input_containers[_]
  not is_exempt(container)
  satisfied := [good | repo = input.parameters.repos[_] ; good = startswith(container.image, repo)]
  not any(satisfied)
  msg := sprintf("container <%v> has an invalid image repo <%v>, allowed repos are %v", [container.name, container.image, input.parameters.repos])
}

violation[{"msg": msg}] {
  container := input_containers[_]
  has(input.parameters.deniedNames, container.name)
  msg := sprintf("container name <%v> is denied", [container.name])
}

input_containers[c] {
  c := input.review.object.spec.containers[_]
}

input_containers[c] {
  c := input.review.object.spec.initContainers[_]
}
