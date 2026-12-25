package kafka.authz

import rego.v1

default allow := false

allow if {
	not deny
}

deny if {
	is_write_operation
	not topic_is_owned
}

deny if {
	is_read_operation
	topic_contains_pii
	not consumer_is_whitelisted_for_pii
}

consumer_whitelist := {"pii": {"pii_consumer"}}

is_write_operation if input.action.operation == "WRITE"

is_read_operation if input.action.operation == "READ"

is_topic_resource if input.action.resourcePattern.resourceType == "TOPIC"

topic_name := input.action.resourcePattern.name if is_topic_resource

principal := {"fqn": parsed.CN, "name": cn_parts[0]} if {
	parsed := parse_user(urlquery.decode(input.requestContext.principal.name))
	cn_parts := split(parsed.CN, ".")
}

parse_user(user) := {key: value |
	parts := split(user, ",")
	[key, value] := split(parts[_], "=")
}

topic_contains_pii if "pii" in data.topic_metadata[topic_name].tags

topic_is_owned if data.topic_metadata[topic_name].owner == principal.name

consumer_is_whitelisted_for_pii if principal.name in consumer_whitelist.pii
