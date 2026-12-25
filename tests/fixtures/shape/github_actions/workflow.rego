package main

import rego.v1

import input as workflow

deny contains msg if {
	some job_name, job in workflow.jobs
	some i, step in job.steps
	action := step.uses
	not pinned(action)
	not startswith(action, "./")
	msg := sprintf("%s step %d: %s is not pinned to a commit", [job_name, i, action])
}

deny contains msg if {
	some job_name
	job := workflow.jobs[job_name]
	object.get(job, ["permissions", "contents"], "none") == "write"
	not workflow.on.release
	msg := sprintf("%s can write contents", [job_name])
}

warn contains "no top-level permissions" if not workflow.permissions

pinned(action) if {
	[_, ref] := split(action, "@")
	regex.match(`^[0-9a-f]{40}$`, ref)
}
