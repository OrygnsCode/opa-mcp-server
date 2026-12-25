package terraform.analysis

import rego.v1

import input as tfplan

blast_radius := 30

weights := {
	"aws_autoscaling_group": {"delete": 100, "create": 10, "modify": 1},
	"aws_instance": {"delete": 10, "create": 1, "modify": 1},
}

default authz := false

authz if {
	score < blast_radius
	not touches_iam
	count(violations) == 0
}

score := s if {
	all := [x |
		some resource_type, crud in weights
		del := crud["delete"] * num_deletes[resource_type]
		new := crud["create"] * num_creates[resource_type]
		mod := crud["modify"] * num_modifies[resource_type]
		x := (del + new) + mod
	]
	s := sum(all)
}

touches_iam if {
	all := resources.aws_iam
	count(all) > 0
}

resource_types := {"aws_autoscaling_group", "aws_instance", "aws_iam", "aws_s3_bucket"}

resources[resource_type] := all if {
	some resource_type in resource_types
	all := [r | some r in tfplan.resource_changes; r.type == resource_type]
}

num_creates[resource_type] := num if {
	some resource_type in resource_types
	num := count([r | some r in resources[resource_type]; "create" in r.change.actions])
}

num_deletes[resource_type] := num if {
	some resource_type in resource_types
	num := count([r | some r in resources[resource_type]; "delete" in r.change.actions])
}

num_modifies[resource_type] := num if {
	some resource_type in resource_types
	num := count([r | some r in resources[resource_type]; "update" in r.change.actions])
}

violations contains msg if {
	some r in resources.aws_s3_bucket
	r.change.after.acl in {"public-read", "public-read-write"}
	msg := sprintf("%s: public bucket", [r.address])
}

violations contains msg if {
	some r in tfplan.resource_changes
	r.change.actions[_] in {"create", "update"}
	missing := {t | some t in data.required_tags} - object.keys(object.get(r.change.after, "tags", {}))
	count(missing) > 0
	msg := sprintf("%s: missing tags %v", [r.address, missing])
}
