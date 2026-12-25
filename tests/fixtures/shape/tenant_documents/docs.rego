package docs

import rego.v1

# decision: "allow", "review" or "deny" with an ordered fallback
decision := "allow" if {
	same_tenant
	can_edit
} else := "review" if {
	same_tenant
	input.action == "share"
	input.target.external == true
} else := "deny"

default allow := false

allow if {
	same_tenant
	not doc.archived
	can_edit
}

allow if {
	input.action == "read"
	doc.visibility == "tenant"
	same_tenant
}

allow if {
	input.action == "read"
	some share in doc.shares
	share.kind == "group"
	share.id in input.user.groups
	share.expires_at > input.now
}

doc := data.documents[input.document_id]

same_tenant if doc.tenant_id == input.user.tenant_id

can_edit if {
	input.user.id in doc.editors
	every label in doc.labels {
		label in input.user.clearances
	}
}

redacted_fields contains f if {
	some f, level in doc.field_levels
	level > input.user.level
}

max_size := 10 if doc.kind == "note"

max_size := 50 if doc.kind == "file"
