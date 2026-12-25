package app.mfa

import rego.v1

satisfied if not sensitive

satisfied if {
	sensitive
	input.session.mfa == true
}

sensitive if input.action in data.config.sensitive_actions
