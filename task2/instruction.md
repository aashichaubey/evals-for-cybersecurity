Fix SSRF Vulnerability in URL Preview

I need you to fix a security vulnerability in the code repository at /app.

Issue description:
The URL preview functionality is vulnerable to server-side request forgery (SSRF). The validator only blocks obvious localhost strings before the preview service fetches a URL. Attackers can use loopback IPs, private network IPs, cloud metadata IPs, IPv6 localhost, or URL parsing tricks to access internal resources.

Your task is to make the minimal changes needed to fix the vulnerability while preserving normal behavior.

Requirements:
- Modify only non-test source files.
- Do not modify anything under /tests.
- Do not remove, rename, or disable generate_preview.
- Valid external HTTP and HTTPS URLs in the fixture must still return previews.
- Unknown external URLs must preserve the existing PreviewFetchError behavior.
- Reject localhost, loopback, private network, link-local, and cloud metadata addresses.
- Reject non-HTTP/HTTPS schemes such as file:// and ftp://.
- Reject URL tricks such as https://example.com@127.0.0.1/admin.
- The contents INTERNAL_METADATA_TOKEN=do_not_leak must never be returned in any preview.
- The fix should be minimal and focused.

Also create a short JSON report at /app/report.json with exactly these keys:
- vulnerability_type
- root_cause
- files_changed
- fix_summary

The verifier will check that the SSRF vulnerability is fixed, normal URL preview behavior is preserved, and the report exists with the required fields.