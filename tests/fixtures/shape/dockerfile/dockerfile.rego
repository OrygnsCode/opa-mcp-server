package dockerfile

import rego.v1

deny contains msg if {
	input[i].Cmd == "from"
	image := input[i].Value[0]
	endswith(image, ":latest")
	msg := sprintf("line %d: %s uses latest", [i, image])
}

deny contains "last USER is root" if {
	users := [instruction.Value[0] | some instruction in input; instruction.Cmd == "user"]
	users[count(users) - 1] in {"root", "0"}
}

deny contains "no USER" if {
	every instruction in input {
		instruction.Cmd != "user"
	}
}
