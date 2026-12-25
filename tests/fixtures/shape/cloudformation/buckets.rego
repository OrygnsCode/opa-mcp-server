package cloudformation

import rego.v1

resources[type] contains {"name": name, "properties": properties} if {
	some name, resource in input.Resources
	type := resource.Type
	properties := object.get(resource, "Properties", {})
}

violations contains msg if {
	some bucket in resources["AWS::S3::Bucket"]
	not bucket.properties.BucketEncryption
	msg := sprintf("%s is not encrypted", [bucket.name])
}

violations contains msg if {
	some group in resources["AWS::EC2::SecurityGroup"]
	some rule in group.properties.SecurityGroupIngress
	open_to_world(rule)
	rule.FromPort <= 22
	rule.ToPort >= 22
	msg := sprintf("%s opens port 22", [group.name])
}

open_to_world(rule) if rule.CidrIp == "0.0.0.0/0"

open_to_world(rule) if net.cidr_contains("::/0", rule.CidrIpv6)

severity(kind) := "high" if {
	kind == "AWS::EC2::SecurityGroup"
} else := "medium" if {
	input.Metadata.Environment == "production"
} else := "low"

report := {name: severity(resource.Type) | some name, resource in input.Resources}
