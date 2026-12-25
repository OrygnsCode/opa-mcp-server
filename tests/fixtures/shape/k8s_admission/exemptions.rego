package kubernetes.admission

import rego.v1

exempt if input.request.namespace in data.exemptions.namespaces

exempt if "system:masters" in input.request.userInfo.groups
