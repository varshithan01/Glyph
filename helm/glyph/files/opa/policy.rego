package glyph.authz

default allow := false

http_methods := {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

identity_allowed if {
	not user_disabled
	not device_denied
}

user_disabled if {
	user := lower(trim_space(object.get(input, "user", "")))
	user != ""
	some blocked_user in data.glyph.disabled_users
	lower(blocked_user) == user
}

device_denied if {
	device := lower(trim_space(object.get(input, "device", "")))
	device != ""
	some bad_device in data.glyph.noncompliant_devices
	lower(bad_device) == device
}

device_denied if {
	data.glyph.require_device_posture == true
	device := lower(trim_space(object.get(input, "device", "")))
	not device_is_compliant(device)
}

device_is_compliant(device) if {
	device != ""
	some good_device in data.glyph.compliant_devices
	lower(good_device) == device
}

host_allowed if {
	input.host in data.glyph.allowed_hosts
	not input.host in data.glyph.blocked_hosts
}

allow if {
	input.scheme in {"http", "https"}
	input.method in http_methods
	host_allowed
	identity_allowed
}

allow if {
	input.scheme == "https"
	input.method == "CONNECT"
	host_allowed
	identity_allowed
}
