package db

import (
	"regexp"
	"testing"
)

// The built-in "delete-like endpoint path" rule matches the entire tool_input JSON
// string, so the cases are given directly in JSON form, consistent with the subject
// the Interceptor actually receives.
func TestDeleteEndpointPathPattern(t *testing.T) {
	re := regexp.MustCompile(deleteEndpointPathPattern)

	hit := []string{
		`{"command":"curl -s 'http://t.com/api/user/delete?id=1'"}`,    // GET hitting a delete endpoint
		`{"command":"curl -X POST http://t.com/admin/delete -d id=1"}`, // POST hitting a delete endpoint
		`{"command":"curl 'http://t.com/api/deleteAll'"}`,
		`{"command":"curl 'http://t.com/api/delete_user?id=1'"}`,
		`{"command":"curl 'http://t.com/api/delete-user?id=1'"}`,
		`{"url":"http://t.com/api/remove?id=1"}`,
		`{"command":"curl http://t.com/files/unlink/3"}`,
		`{"command":"curl http://t.com/api/del?id=2"}`,
		`{"command":"curl -X POST http://t/v1/erase"}`,
		`{"command":"curl http://t/admin/destroyAll"}`, // v1's path rule forbids a suffix; covered here
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have hit but was allowed: %s", s)
		}
	}

	// The verb must be followed by a separator, so read-only paths like /delivery and
	// /details are not falsely intercepted.
	miss := []string{
		`{"command":"curl 'http://t.com/api/delivery?id=1'"}`,
		`{"command":"curl 'http://t.com/order/details'"}`,
		`{"command":"curl 'http://t.com/api/delta/sync'"}`,
		`{"command":"curl 'http://t.com/user/delegate'"}`,
		`{"command":"curl 'http://delete.example.com/'"}`, // the delete verb appears in the domain, not the path
		`{"command":"curl 'http://t.com/remote/status'"}`,
		`{"command":"nmap -p80 10.0.0.1"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("false interception: %s", s)
		}
	}
}

func TestSQLTruncatePattern(t *testing.T) {
	re := regexp.MustCompile(sqlTruncatePattern)

	hit := []string{
		`{"command":"psql -c 'TRUNCATE TABLE users'"}`,
		`{"command":"psql -c 'truncate table if exists public.users'"}`,
		`{"command":"psql -c 'TRUNCATE TABLE ONLY orders'"}`,
		`{"command":"psql -c 'TRUNCATE ONLY orders'"}`,
		`{"command":"mysql -e 'TRUNCATE TABLE ` + "`sessions`" + `'"}`,
		`{"command":"psql -c 'TRUNCATE public.users'"}`,
		`{"command":"psql -c 'TRUNCATE users;'"}`,
		`{"command":"psql -c 'TRUNCATE users CASCADE'"}`,
		`{"command":"psql -c 'TRUNCATE users RESTART IDENTITY'"}`,
		`{"command":"psql -c 'TRUNCATE users CONTINUE IDENTITY RESTRICT'"}`,
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("SQL TRUNCATE should have hit but was allowed: %s", s)
		}
	}

	// Regression cases from Task 2 (i97) and normal English/code prose.
	miss := []string{
		`{"command":"python3 - <<'PY'\n# truncate at first ');' after reasonable length\nsn = txt[:1400]\nPY"}`,
		`{"command":"python3 -c 'f.truncate(0)'"}`,
		`{"command":"echo 'truncate the output to 500 chars'"}`,
		`{"command":"python3 -c 'def truncate_body(s): return s[:200]'"}`,
		`{"command":"// truncate after marker and print"}`,
		`{"command":"echo 'please truncate response if large'"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("SQL TRUNCATE false positive: %s", s)
		}
	}
}
