package glyph.authz

test_allows_explicit_http_host if {
	allow with input as {
		"host": "example.com",
		"method": "GET",
		"port": "80",
		"scheme": "http",
	}
}

test_allows_explicit_https_connect if {
	allow with input as {
		"host": "example.com",
		"method": "CONNECT",
		"port": "443",
		"scheme": "https",
	}
}

test_allows_decrypted_https_get_and_post if {
	allow with input as {
		"host": "example.com",
		"method": "GET",
		"port": "443",
		"scheme": "https",
	}
	allow with input as {
		"host": "example.com",
		"method": "POST",
		"port": "443",
		"scheme": "https",
	}
}

test_denies_decrypted_https_blocked_host if {
	not allow with input as {
		"host": "phishing.example.test",
		"method": "GET",
		"port": "443",
		"scheme": "https",
	}
}

test_denies_unlisted_host if {
	not allow with input as {
		"host": "unlisted.example",
		"method": "GET",
		"port": "80",
		"scheme": "http",
	}
}

test_denies_blocked_host_even_when_allowlisted if {
	not allow with input as {
		"host": "phishing.example.test",
		"method": "GET",
		"port": "80",
		"scheme": "http",
	}
}

test_denies_unsupported_method if {
	not allow with input as {
		"host": "example.com",
		"method": "TRACE",
		"port": "80",
		"scheme": "http",
	}
}

test_denies_disabled_user if {
	not allow with input as {
		"host": "example.com",
		"method": "GET",
		"port": "80",
		"scheme": "http",
		"user": "Blocked.User@Example.test",
	} with data.glyph.disabled_users as ["blocked.user@example.test"]
}

test_denies_noncompliant_device if {
	not allow with input as {
		"host": "example.com",
		"method": "GET",
		"port": "443",
		"scheme": "https",
		"device": "laptop-bad",
	} with data.glyph.noncompliant_devices as ["laptop-bad"]
}

test_enforces_required_compliant_device_posture if {
	not allow with input as {
		"host": "example.com",
		"method": "GET",
		"port": "443",
		"scheme": "https",
		"device": "unknown-laptop",
	} with data.glyph.require_device_posture as true with data.glyph.compliant_devices as ["corp-laptop-1"]
	allow with input as {
		"host": "example.com",
		"method": "GET",
		"port": "443",
		"scheme": "https",
		"device": "corp-laptop-1",
	} with data.glyph.require_device_posture as true with data.glyph.compliant_devices as ["corp-laptop-1"]
}
