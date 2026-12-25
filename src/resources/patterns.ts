/**
 * Rego pattern library, served as `opa://patterns`. People and agents copy
 * these into their own policies, so tests/integration/shipped-patterns.test.ts
 * holds every block to `opa fmt`, `opa check --strict` and Regal, runs its
 * tests as Rego v1 and v2, and alters each field of a denied request.
 */
export const PATTERNS = `# Rego pattern library

Common Rego patterns with tests and pitfalls, to copy and adapt. The tests
include requests with fields missing, null and of the wrong type; keep that
part when you change the policy.

---

## 1. Role-based access control (RBAC)

**When to use:** every user has one or more
roles, and each role grants a set of actions.

\`\`\`rego
package rbac

import rego.v1

# Extend as roles evolve.
permissions := {
	"admin": {"read", "write", "delete", "manage_users"},
	"editor": {"read", "write"},
	"viewer": {"read"},
}

default allow := false

allow if {
	some role in input.user.roles
	input.action in permissions[role]
}

# Why it was denied, for an audit log. Each value has a default: sprintf with
# an undefined argument drops the whole rule.
deny_reasons contains reason if {
	not allow
	reason := sprintf("user %v with roles %v may not %v", [
		object.get(input, ["user", "id"], "<none>"),
		object.get(input, ["user", "roles"], []),
		object.get(input, "action", "<no action>"),
	])
}
\`\`\`

**Test:**

\`\`\`rego
package rbac_test

import data.rbac
import rego.v1

test_admin_can_delete if {
	rbac.allow with input as {"user": {"id": "alice", "roles": ["admin"]}, "action": "delete"}
}

test_viewer_cannot_delete if {
	not rbac.allow with input as {"user": {"id": "bob", "roles": ["viewer"]}, "action": "delete"}
}

# Every field absent, null or of the wrong type is a denial with a reason.
test_malformed_requests_denied if {
	requests := [
		{},
		{"action": "read"},
		{"user": null, "action": "read"},
		{"user": {"id": "alice"}, "action": "read"},
		{"user": {"id": "alice", "roles": "admin"}, "action": "read"},
		{"user": {"id": "alice", "roles": ["admin"]}},
		{"user": {"id": "alice", "roles": ["admin"]}, "action": ["read"]},
	]
	every request in requests {
		not rbac.allow with input as request
		count(rbac.deny_reasons) == 1 with input as request
	}
}
\`\`\`

**Pitfalls:**
- Move \`permissions\` to data once the table grows or changes more often
  than the policy.
- Roles overlap with groups in most identity systems; map one to the other
  at the boundary rather than carrying both.

---

## 2. Attribute-based access control (ABAC)

**When to use:** the decision also
depends on the resource (owner, organization, classification) or the
context.

\`\`\`rego
package abac

import rego.v1

default allow := false

# The owner reads their own resource.
allow if {
	input.action == "read"
	same_id(input.user.id, input.resource.owner_id)
	visible
}

# Anyone signed in reads a shared resource.
allow if {
	input.action == "read"
	is_string(input.user.id)
	input.resource.shared == true
	visible
}

# Admins do anything within their organization.
allow if {
	"admin" in input.user.roles
	same_org
}

# A secret stays within its organization, whoever owns or shares it. Written
# as a condition that has to hold rather than as \`not secret\`: a resource
# without a classification is then treated as a secret one.
visible if input.resource.classification in {"public", "internal"}

visible if same_org

same_org if same_id(input.user.org_id, input.resource.org_id)

# null == null and "" == "" hold, so two missing ids would be the same person.
same_id(a, b) if {
	is_string(a)
	a != ""
	a == b
}
\`\`\`

**Test:**

\`\`\`rego
package abac_test

import data.abac
import rego.v1

alice := {"id": "alice", "org_id": "acme", "roles": []}

report := {"owner_id": "alice", "org_id": "acme", "classification": "internal"}

test_owner_reads if {
	abac.allow with input as {"action": "read", "user": alice, "resource": report}
}

test_owner_cannot_delete if {
	not abac.allow with input as {"action": "delete", "user": alice, "resource": report}
}

test_shared_across_organizations_unless_secret if {
	shared := object.union(report, {"owner_id": "bob", "org_id": "other", "shared": true})
	abac.allow with input as {"action": "read", "user": alice, "resource": shared}

	secret := object.union(shared, {"classification": "secret"})
	not abac.allow with input as {"action": "read", "user": alice, "resource": secret}

	unclassified := object.remove(shared, ["classification"])
	not abac.allow with input as {"action": "read", "user": alice, "resource": unclassified}
}

test_admin_stays_in_the_organization if {
	admin := object.union(alice, {"id": "root", "roles": ["admin"]})
	abac.allow with input as {"action": "delete", "user": admin, "resource": report}

	elsewhere := object.union(report, {"org_id": "other"})
	not abac.allow with input as {"action": "delete", "user": admin, "resource": elsewhere}
}

test_missing_ids_match_nobody if {
	every id in [null, "", 0] {
		user := {"id": id, "org_id": id, "roles": ["admin"]}
		resource := {"owner_id": id, "org_id": id, "classification": "public"}
		not abac.allow with input as {"action": "read", "user": user, "resource": resource}
	}
	not abac.allow with input as {"action": "read", "user": {}, "resource": {}}
	not abac.allow with input as {}
}
\`\`\`

**Pitfalls:**
- Several \`allow\` rules combine with OR. A later rule cannot override an
  earlier one: two rules giving different values for the same document is
  an \`eval_conflict_error\`, and evaluation fails. Express a denial as a
  condition the permissive rules must pass, as \`visible\` does above.
- A bare reference such as \`input.resource.shared\` holds for every value
  except \`false\`, including \`"false"\`, \`0\` and \`null\`. Compare booleans
  with \`== true\`.

---

## 3. Kubernetes admission control

**When to use:** OPA itself is the validating
webhook and receives the AdmissionReview. Gatekeeper templates differ: see
the pitfalls.

\`\`\`rego
package k8s.admission

import rego.v1

# Every container of the pod: init and ephemeral containers run too.
containers contains container if {
	input.request.kind.kind == "Pod"
	some field in ["containers", "initContainers", "ephemeralContainers"]
	some container in object.get(input.request.object.spec, field, [])
}

# An empty or unrelated document has no containers to find fault with.
deny contains "the input is not an AdmissionReview" if not input.request.kind.kind

deny contains msg if {
	some container in containers
	not has_memory_limit(container)
	msg := sprintf("container %v in pod %v has no memory limit", [name_of(container), pod_name])
}

# Anything but an explicit false counts as privileged, and a request without a
# namespace is checked like any other.
deny contains msg if {
	object.get(input.request, "namespace", "") != "kube-system"
	some container in containers
	object.get(container, ["securityContext", "privileged"], false) != false
	msg := sprintf("container %v in pod %v is privileged", [name_of(container), pod_name])
}

has_memory_limit(container) if container.resources.limits.memory != null

# Messages read names with a default: sprintf with an undefined argument would
# drop the whole deny.
name_of(container) := object.get(container, "name", "<unnamed>")

pod_name := object.get(input.request.object, ["metadata", "name"], "<unnamed>")
\`\`\`

**Test:**

\`\`\`rego
package k8s.admission_test

import data.k8s.admission
import rego.v1

app := {"name": "app", "resources": {"limits": {"memory": "128Mi"}}}

root := object.union(app, {"securityContext": {"privileged": true}})

pod(spec) := {"request": {
	"kind": {"kind": "Pod"},
	"namespace": "apps",
	"object": {"metadata": {"name": "web"}, "spec": spec},
}}

test_good_pod if {
	count(admission.deny) == 0 with input as pod({"containers": [app]})
}

test_every_kind_of_container_is_checked if {
	every field in ["containers", "initContainers", "ephemeralContainers"] {
		admission.deny == {"container app in pod web is privileged"} with input as pod({field: [root]})
	}
}

test_memory_limit if {
	expected := {"container app in pod web has no memory limit"}
	every resources in [{}, {"limits": {}}, {"limits": {"memory": null}}] {
		container := {"name": "app", "resources": resources}
		admission.deny == expected with input as pod({"containers": [container]})
	}
}

test_only_kube_system_is_exempt if {
	request := pod({"containers": [root]}).request
	system := object.union(request, {"namespace": "kube-system"})
	count(admission.deny) == 0 with input as {"request": system}

	nowhere := object.remove(request, ["namespace"])
	count(admission.deny) == 1 with input as {"request": nowhere}
}

test_anything_but_a_review_is_denied if {
	every document in [{}, {"kind": "Pod"}, {"request": {}}, "apiVersion: v1", null] {
		admission.deny == {"the input is not an AdmissionReview"} with input as document
	}
}

test_missing_names_do_not_silence_a_deny if {
	nameless := pod({"containers": [object.remove(root, ["name"])]})
	unnamed := json.remove(nameless, ["request/object/metadata"])
	admission.deny == {"container <unnamed> in pod <unnamed> is privileged"} with input as unnamed
}
\`\`\`

**Pitfalls:**
- Ephemeral containers arrive through the \`pods/ephemeralcontainers\`
  subresource, so register the webhook for it.
- Pods created by Deployments and other controllers are admitted as Pods,
  so a Pod check stops them when the pods are created. Check the
  controllers' \`spec.template.spec\` too to reject them at apply time, and
  in CI, where the controller manifest is all there is.
- A comparison against an optional field, such as
  \`input.request.namespace != "kube-system"\`, is undefined when the field
  is missing, and the whole deny goes silent. Give the field a default
  with \`object.get\`.
- Gatekeeper templates read \`input.review.object\` and \`input.parameters\`,
  define \`violation[{"msg": msg}]\`, and are Rego v0 unless the template
  opts in to v1.

---

## 4. Infrastructure-as-code gates (Terraform)

**When to use:** check a Terraform
plan before apply. Evaluate the JSON plan (\`terraform show -json plan.out\`),
which holds the final values after variables and modules are resolved.

\`\`\`rego
package terraform

import rego.v1

# Resources that will exist after apply: created, updated or replaced.
# resource_changes is flat, so it includes resources inside modules. A delete
# has no \`after\` and is left out.
changes contains change if {
	some change in input.resource_changes
	some action in change.change.actions
	action in {"create", "update"}
}

public_acls := {"public-read", "public-read-write", "authenticated-read"}

# A managed policy, or one written inline on a role, user or group.
policy_types := {
	"aws_iam_policy",
	"aws_iam_role_policy",
	"aws_iam_user_policy",
	"aws_iam_group_policy",
}

# An empty or unrelated document has no resources to find fault with.
deny contains "the input is not a Terraform plan in JSON" if {
	not input.resource_changes
	not input.planned_values
}

# Since version 4 of the AWS provider a bucket's ACL is usually its own
# resource.
deny contains msg if {
	some change in changes
	change.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	change.change.after.acl in public_acls
	msg := sprintf("%s: ACL %s makes the bucket public", [change.address, change.change.after.acl])
}

deny contains msg if {
	some change in changes
	change.type in policy_types
	some statement in as_list(json.unmarshal(change.change.after.policy).Statement)
	statement.Effect == "Allow"
	some action in as_list(statement.Action)
	action in {"*", "*:*"}
	"*" in as_list(statement.Resource)
	msg := sprintf("%s: allows every action on every resource", [change.address])
}

# A value Terraform computes during apply is not in the plan, so the rules
# above cannot see it. Fail rather than pass it unchecked.
deny contains msg if {
	some change in changes
	some attribute in ["acl", "policy"]
	change.change.after_unknown[attribute] == true
	msg := sprintf("%s: %s is known only after apply, so it cannot be checked", [
		change.address,
		attribute,
	])
}

# AWS takes one value or a list for Statement, Action and Resource. Reading
# only lists lets the most common admin policy, {"Action": "*"}, through.
as_list(value) := value if is_array(value)

as_list(value) := [value] if not is_array(value)
\`\`\`

**Test:**

\`\`\`rego
package terraform_test

import data.terraform
import rego.v1

plan(type, after) := {"resource_changes": [{
	"address": "module.x.this",
	"type": type,
	"change": {"actions": ["create"], "after": after, "after_unknown": {}},
}]}

iam(statement) := {"policy": json.marshal({"Statement": statement})}

test_public_acl if {
	expected := {"module.x.this: ACL public-read makes the bucket public"}
	terraform.deny == expected with input as plan("aws_s3_bucket_acl", {"acl": "public-read"})
	count(terraform.deny) == 0 with input as plan("aws_s3_bucket_acl", {"acl": "private"})
}

# One value or a list, in every position, on every resource that holds one.
test_admin_policy_in_every_spelling if {
	expected := {"module.x.this: allows every action on every resource"}
	every type in terraform.policy_types {
		every action in ["*", ["*"], ["s3:GetObject", "*"], "*:*"] {
			statement := {"Effect": "Allow", "Action": action, "Resource": "*"}
			terraform.deny == expected with input as plan(type, iam(statement))
			terraform.deny == expected with input as plan(type, iam([statement]))
		}
	}
}

test_scoped_and_deny_policies_pass if {
	statements := [
		{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
		{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::logs/*"},
		{"Effect": "Deny", "Action": "*", "Resource": "*"},
	]
	count(terraform.deny) == 0 with input as plan("aws_iam_policy", iam(statements))
}

test_anything_but_a_plan_is_denied if {
	every document in [{}, {"resource": {}}, "terraform", null] {
		terraform.deny == {"the input is not a Terraform plan in JSON"} with input as document
	}
	count(terraform.deny) == 0 with input as {"planned_values": {}}
}

test_unknown_until_apply if {
	unknown := json.patch(plan("aws_iam_policy", {}), [{
		"op": "add",
		"path": "/resource_changes/0/change/after_unknown/policy",
		"value": true,
	}])
	count(terraform.deny) == 1 with input as unknown
}

test_deleted_resources_are_left_out if {
	deleted := json.patch(plan("aws_s3_bucket_acl", null), [{
		"op": "replace",
		"path": "/resource_changes/0/change/actions",
		"value": ["delete"],
	}])
	count(terraform.deny) == 0 with input as deleted
}
\`\`\`

**Pitfalls:**
- \`planned_values.root_module.resources\` holds only root-module resources;
  module resources are nested under \`child_modules\`. \`resource_changes\` is
  flat and holds them all.
- \`change.actions\` is \`["create"]\`, \`["update"]\`, \`["delete"]\`,
  \`["no-op"]\`, \`["read"]\`, or for a replacement \`["delete", "create"]\` or
  \`["create", "delete"]\`. Testing for a create or an update in it covers
  all of them.
- A statement with \`NotAction\` or \`NotResource\` grants everything except
  what it lists; the rule above does not look at those.
- In CI, run \`opa exec --fail --decision\` on a rule that is defined only
  when nothing is denied (\`ok if count(deny) == 0\`). \`--fail-defined\` and
  \`--fail-non-empty\` on \`deny\` pass a misspelled decision name.

---

## 5. API authorization (HTTP request gating)

**When to use:** at an API gateway or
in middleware, check each request against the caller's identity.

\`\`\`rego
package api.authz

import rego.v1

# No sign-in needed.
public_endpoints := {
	{"method": "GET", "path": ["health"]},
	{"method": "GET", "path": ["version"]},
}

default allow := false

allow if {"method": input.method, "path": input.path} in public_endpoints

# Users read their own data, and change it with the "write" scope.
allow if {
	input.method == "GET"
	own_data
}

allow if {
	input.method in {"POST", "PUT", "PATCH", "DELETE"}
	"write" in input.user.scopes
	own_data
}

own_data if {
	input.path[0] == "users"
	is_string(input.user.id)
	input.path[1] == input.user.id
}
\`\`\`

**Test:**

\`\`\`rego
package api.authz_test

import data.api.authz
import rego.v1

alice := {"id": "alice", "scopes": ["write"]}

test_public_endpoint if {
	authz.allow with input as {"method": "GET", "path": ["health"]}
	not authz.allow with input as {"method": "POST", "path": ["health"]}
	not authz.allow with input as {"method": "GET", "path": ["health", "keys"]}
}

test_own_data if {
	authz.allow with input as {"method": "GET", "path": ["users", "alice"], "user": alice}
	authz.allow with input as {"method": "PUT", "path": ["users", "alice"], "user": alice}
	not authz.allow with input as {"method": "GET", "path": ["users", "bob"], "user": alice}
}

test_writing_takes_the_scope if {
	every scopes in [[], null, "write", ["read"]] {
		request := {"method": "PUT", "path": ["users", "alice"], "user": {"id": "alice", "scopes": scopes}}
		not authz.allow with input as request
	}
}

test_malformed_requests_denied if {
	requests := [
		{},
		{"method": "GET"},
		{"method": "GET", "path": ["users", "alice"]},
		{"method": "GET", "path": ["users"], "user": alice},
		{"method": "GET", "path": "/users/alice", "user": alice},
		{"method": "GET", "path": ["users", null], "user": {"id": null}},
		{"path": ["users", "alice"], "user": alice},
	]
	every request in requests {
		not authz.allow with input as request
	}
}
\`\`\`

**Pitfalls:**
- \`input.path\` is an array (\`["users", "alice"]\`), not a string. Build it
  in one place, at the gateway.
- Matching a raw path string by prefix lets \`/public/../admin\`,
  \`/public/%2e%2e/admin\` and \`//admin\` through. Decode once, split into
  segments, and reject empty, \`.\` and \`..\` segments and any that still
  contain \`%\`.
- \`input.user\` has to come from a token the gateway verified. A policy that
  reads claims with \`io.jwt.decode\` alone trusts whoever wrote the token;
  use \`io.jwt.decode_verify\`.

---

## 6. Rate limiting (sliding window)

**When to use:** allow N requests per principal
per window at modest volume. For high throughput use a dedicated rate
limiter.

\`\`\`rego
package rate

import rego.v1

limit := 100

window_ns := 60 * 1000000000

default allow := false

# The first two conditions are what keeps a request without a principal, or an
# OPA whose data has not been loaded, from counting zero requests.
allow if {
	is_string(input.principal)
	is_object(data.requests)
	count(recent) < limit
}

# data.requests[principal] is an array of nanosecond timestamps. The clock is
# OPA's own: a time taken from the input could be set by the caller.
recent := [t |
	some t in object.get(data.requests, input.principal, [])
	t > time.now_ns() - window_ns
]
\`\`\`

**Test:**

\`\`\`rego
package rate_test

import data.rate
import rego.v1

now := 1700000000000000000

# n requests, one a millisecond, the last one just now.
requests(n) := {"alice": [t | some i in numbers.range(1, n); t := now - (i * 1000000)]}

test_under_and_at_the_limit if {
	rate.allow with input.principal as "alice"
		with data.requests as requests(99)
		with time.now_ns as now
	not rate.allow with input.principal as "alice"
		with data.requests as requests(100)
		with time.now_ns as now
}

test_old_requests_do_not_count if {
	rate.allow with input.principal as "alice"
		with data.requests as requests(100)
		with time.now_ns as now + rate.window_ns
}

test_first_request if {
	rate.allow with input.principal as "bob" with data.requests as requests(100)
}

test_no_principal_or_no_data_is_denied if {
	every request in [{}, {"principal": null}, {"principal": ["alice"]}] {
		not rate.allow with input as request with data.requests as {}
	}
	not rate.allow with input.principal as "alice"
}
\`\`\`

**Pitfalls:**
- \`data.requests\` grows without bound unless the writer prunes what is
  outside the window.
- The limit is approximate: two decisions made at the same moment can both
  see \`limit - 1\` and both allow. For a strict limit, take a token from a
  bucket at the gateway and let OPA check the token.
- A rule named \`count\` would shadow the built-in, and a call to \`count\`
  would then resolve to the rule.

---

## 7. AI agent tool calls

**When to use:** an agent host (an MCP client, an agent
framework) asks OPA before it runs each tool call the model makes. The tool
name and its arguments come from the model; who the agent acts for and what
that person approved come from the host.

\`\`\`rego
package agent.tools

import rego.v1

# input.tool:    the tool, qualified by its server, such as "files.write"
# input.args:    its arguments, exactly as the model produced them
# input.session: from the host, never the model:
#   {"user": "alice", "workspace": "/work/alice", "domain": "acme.com",
#    "approved": ["files.write"]}

# Tools that only read run without approval.
read_only := {"files.read", "github.get_issue", "github.search_code"}

# Tools that change something run once the user approved them.
needs_approval := {"files.write", "github.create_issue", "mail.send"}

# The arguments the rules below look at. A tool may take others, such as bcc.
checked_args := {
	"files.read": {"path"},
	"files.write": {"path", "content"},
	"mail.send": {"to", "subject", "body"},
}

default allow := false

allow if {
	permitted
	count(deny) == 0
}

permitted if input.tool in read_only

permitted if {
	input.tool in needs_approval
	input.tool in input.session.approved
}

# Each deny negates a rule that reads the argument itself. Negating
# inside_workspace(input.args.path) instead would let a call with no path
# through: the missing argument leaves the whole deny undefined.
deny contains "the path is outside the workspace" if {
	startswith(input.tool, "files.")
	not inside_workspace
}

deny contains "mail goes only to addresses in the user's domain" if {
	input.tool == "mail.send"
	not recipients_in_domain
}

deny contains sprintf("%v takes an argument that is not checked: %v", [input.tool, name]) if {
	checked := checked_args[input.tool]
	some name, _ in input.args
	not name in checked
}

# Compared segment by segment: a string prefix would let /work/alice-old
# through, and . or .. segments would climb out.
inside_workspace if {
	is_string(input.args.path)
	parts := split(input.args.path, "/")
	root := split(input.session.workspace, "/")
	count(root) > 1
	count(parts) > count(root)
	array.slice(parts, 0, count(root)) == root
	every part in array.slice(parts, 1, count(parts)) {
		not part in {"", ".", ".."}
	}
}

in_domain(address) if {
	is_string(address)
	[user, domain] := split(lower(address), "@")
	user != ""
	domain == lower(input.session.domain)
}

# \`every\` holds for an empty list, so ask for a list with someone in it first.
recipients_in_domain if {
	is_array(input.args.to)
	count(input.args.to) > 0
	every to in input.args.to {
		in_domain(to)
	}
}
\`\`\`

**Test:**

\`\`\`rego
package agent.tools_test

import data.agent.tools
import rego.v1

session := {
	"user": "alice",
	"workspace": "/work/alice",
	"domain": "acme.com",
	"approved": ["files.write", "mail.send"],
}

call(tool, args) := {"tool": tool, "args": args, "session": session}

test_approval if {
	tools.allow with input as call("github.get_issue", {"number": 1})
	tools.allow with input as call("files.write", {"path": "/work/alice/a.md", "content": ""})
	not tools.allow with input as call("github.create_issue", {"title": "x"})
	not tools.allow with input as call("shell.exec", {"cmd": "ls"})
	not tools.allow with input as {"args": {}, "session": session}
}

test_files_stay_in_the_workspace if {
	paths := [
		"/work/alice-old/a.md",
		"/work/alice/../bob/a.md",
		"/work/alice//a.md",
		"/work/alice",
		"/etc/passwd",
		["/work/alice/a.md"],
		null,
	]
	every path in paths {
		not tools.allow with input as call("files.read", {"path": path})
	}
	not tools.allow with input as call("files.read", {})
}

test_mail_stays_in_the_domain if {
	tools.allow with input as call("mail.send", {"to": ["bob@acme.com", "Carol@ACME.com"]})
	recipients := [
		"bob@acme.com",
		["eve@evil.com"],
		["eve@evil.com,bob@acme.com"],
		["bob@acme.com@evil.com"],
		["@acme.com"],
		["bob@acme.com", 7],
		[],
		null,
	]
	every to in recipients {
		not tools.allow with input as call("mail.send", {"to": to})
	}
	not tools.allow with input as call("mail.send", {})
}

test_an_unchecked_argument_is_refused if {
	args := {"to": ["bob@acme.com"], "bcc": ["eve@evil.com"]}
	not tools.allow with input as call("mail.send", args)
}

# What the host leaves out must not widen what the model may do.
test_an_incomplete_session_allows_less if {
	mail := call("mail.send", {"to": ["eve@evil.com"]})
	file := call("files.read", {"path": "/etc/passwd"})
	every field in ["workspace", "domain", "approved"] {
		less := object.remove(session, [field])
		not tools.allow with input as object.union(mail, {"session": null}) with input.session as less
		not tools.allow with input as object.union(file, {"session": null}) with input.session as less
	}
}
\`\`\`

**Pitfalls:**
- A prompt injection controls the tool name and the arguments, so treat
  them as untrusted input: exact names, checked types, no argument the
  policy does not know. An \`approved\` field inside \`input.args\` would let
  the model approve itself.
- A deny that never fires allows the call. \`not f(input.args.path)\` is not
  true when \`path\` is missing: the missing argument leaves the whole rule
  undefined, so negate a rule that reads the argument itself. A message
  built with \`sprintf\` from a missing value drops its deny in the same way.
- Hosts name these fields differently (\`tool_name\` and \`tool_input\` in a
  Claude Code hook). Map them to one shape at the boundary, and refuse a
  request that does not have it.
- Decide on the path the host will actually open, after it resolves
  symlinks; this policy sees only the string.
- \`endswith(to, "@acme.com")\` accepts \`eve@evil.com,ceo@acme.com\`. Split the
  address and compare the domain whole.

---

For more patterns, see:

- OPA Playground: https://play.openpolicyagent.org/
- Awesome OPA: https://github.com/anderseknert/awesome-opa
`;
