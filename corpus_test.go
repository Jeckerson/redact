package redact_test

import (
	"strings"
	"testing"

	"github.com/Jeckerson/redact"
)

// Every token here is invented. They are put together from parts, so that no
// line of this file looks like a live one to a secret scanner.
var (
	fakeJWT       = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".dBjftJeZ4CVPmB92K27uhbUJU1p1rXwW"
	fakeJWE       = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0" + "..48V1_ALb6US04U3b" + ".5eym8TW_c8SuK0ltJ3rpYI" + ".XFBoMYUZodetZdvT"
	fakeGitHub    = "ghp_" + strings.Repeat("A1", 18)
	fakeGitHubPAT = "github_pat_" + strings.Repeat("B2", 20)
	fakeGitHubApp = "ghs_" + "1234567_" + fakeJWT
	fakeGitLab    = "glpat-" + strings.Repeat("c3", 10)
	fakeAtlassian = "ATATT" + "3xFfGF0" + strings.Repeat("x4", 12)
	fakeSlack     = "xoxb-" + "123456789012-123456789012-" + strings.Repeat("d5", 12)
	fakeSlackApp  = "xapp-" + "1-A012345-123456789012-" + strings.Repeat("e6", 16)
	fakeSlackHook = "https://hooks.slack.com/" + "services/T0123456/B0123456/" + strings.Repeat("f7", 12)
	fakeAWS       = "AKIA" + "IOSFODNN7EXAMPLE"
	fakeGoogle    = "AIza" + "Sy" + strings.Repeat("G8h", 11)
	fakeGoogleSec = "GOCSPX-" + strings.Repeat("H9i-", 7)
	fakeStripe    = "sk_live_" + strings.Repeat("J1", 12)
	fakeStripeHk  = "whsec_" + strings.Repeat("K2", 16)
	fakeOpenAI    = "sk-proj-" + strings.Repeat("L3_-", 12)
	fakeAnthropic = "sk-ant-" + "api03-" + strings.Repeat("M4-_", 12)
	fakeNPM       = "npm_" + strings.Repeat("N5", 18)
	fakeAzure     = "abc" + "8Q~" + strings.Repeat("P6~.", 8)
	fakeNonce     = "9HrLEupP5n3w1PbWpKspDx_ftEoHPiXj29PJ4FO1vx4"
	fakePEM       = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nq83vEjRWeJA=\n-----END " + "RSA PRIVATE KEY-----"
)

// corpus is the specification: exact input, exact output. The entries that are
// not changed matter as much as the others. Masking ordinary text makes people
// switch masking off.
var corpus = []struct{ name, in, want string }{
	{"empty", "", ""},
	{"prose", "The login page answers 500 since the last deploy.", "The login page answers 500 since the last deploy."},
	{"accents", "A palavra-passe não funciona, já tentei três vezes.", "A palavra-passe não funciona, já tentei três vezes."},

	// A name and its value.
	{"equals", "password=hunter2", "password=«[REDACTED:secret]»"},
	{"colon", "Password: hunter2", "Password: «[REDACTED:secret]»"},
	{"spaces", "api-key = abc123def", "api-key = «[REDACTED:secret]»"},
	{"name of two words", "API key: abc123def", "API key: «[REDACTED:secret]»"},
	{"environment variable", "export DB_PASSWORD=hunter2 PORT=8080", "export DB_PASSWORD=«[REDACTED:secret]» PORT=8080"},
	{"prefixed token", "SERVICE_API_TOKEN=abc123", "SERVICE_API_TOKEN=«[REDACTED:secret]»"},
	{"access_token", "access_token=abc123&expires_in=3600", "access_token=«[REDACTED:secret]»&expires_in=3600"},
	{"camel case", "accessToken: abc123, tokenType: x", "accessToken: «[REDACTED:secret]», tokenType: x"},
	{"glued name", "dbpassword=hunter2", "dbpassword=«[REDACTED:secret]»"},
	{"numbered name", "PASSWORD_2=hunter2", "PASSWORD_2=«[REDACTED:secret]»"},
	{"client secret", "client_secret=s3cr3t-value", "client_secret=«[REDACTED:secret]»"},
	{"AWS secret key", "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG", "aws_secret_access_key=«[REDACTED:secret]»"},
	{"connection string", "Server=db;User Id=app;Password=hunter2;Encrypt=true", "Server=db;User Id=app;Password=«[REDACTED:secret]»;Encrypt=true"},
	{"Azure connection string", "AccountName=files;AccountKey=abc123==;Suffix=x", "AccountName=files;AccountKey=«[REDACTED:secret]»;Suffix=x"},
	{"hash rocket", ":password => 'hunter2'", ":password => '«[REDACTED:secret]»'"},
	{"index", "$config['password'] = 'hunter2';", "$config['password'] = '«[REDACTED:secret]»';"},
	{"Go struct", `{User:app Password:hunter2 Port:5432}`, `{User:app Password:«[REDACTED:secret]» Port:5432}`},
	{"XML", "<user>app</user><password>hunter2</password>", "<user>app</user><password>«[REDACTED:secret]»</password>"},
	{"XML with a namespace and an attribute", `<s:Password Type="text">hunter2</s:Password>`, `<s:Password Type="text">«[REDACTED:secret]»</s:Password>`},
	{"XML with CDATA", "<password><![CDATA[hunt<er2]]></password>", "<password>«[REDACTED:secret]»</password>"},
	{"XML that is cut off", "<user>app</user><password>$hunter2", "<user>app</user><password>«[REDACTED:secret]»"},
	{"XML that is cut off, on several lines", "<password>hunter2\n<next>", "<password>«[REDACTED:secret]»\n<next>"},
	{"XML value with a space in front", "<password> hunter2 </password>", "<password>«[REDACTED:secret]»</password>"},
	{"placeholder in a manual", `set it to "<user>:<password>" and restart <service>`, `set it to "<user>:<password>" and restart <service>`},
	{"placeholder in a URL", "postgres://<user>:<password>@<host>/db and restart", "postgres://<user>:<password>@<host>/db and restart"},
	{"XML without a secret", "<password/><b>bold</b> a > b, x -> y", "<password/><b>bold</b> a > b, x -> y"},
	{"name after another name", "err: password=hunter2", "err: password=«[REDACTED:secret]»"},
	{"two on a line", "password=hunter2, token=abc123", "password=«[REDACTED:secret]», token=«[REDACTED:secret]»"},
	{"name in a comment", "//password: hunter2 //token:abc123", "//password: «[REDACTED:secret]» //token:«[REDACTED:secret]»"},
	{"name behind what looks like a URL", "see db://the token: abc123, x://password: hunter2", "see db://the token: «[REDACTED:secret]», x://password: «[REDACTED:secret]»"},
	{"host with the name of a secret", "http://auth-token:8080/health", "http://auth-token:8080/health"},
	{"space behind the separator", "password= hunter2", "password= «[REDACTED:secret]»"},
	{"last in brackets", "(token=abc123) {Password:hunter2} [pwd: x]", "(token=«[REDACTED:secret]») {Password:«[REDACTED:secret]»} [pwd: «[REDACTED:secret]»]"},
	{"number in JSON", `{"password":12345678}`, `{"password":«[REDACTED:secret]»}`},
	{"punctuation in the value", "password=hun!t(er)2 next", "password=«[REDACTED:secret]» next"},

	// Quotes.
	{"double quotes", `PASSWORD: "hunter 2"`, `PASSWORD: "«[REDACTED:secret]»"`},
	{"JSON in text", `status 400: {"access_token":"abc123","n":1}`, `status 400: {"access_token":"«[REDACTED:secret]»","n":1}`},
	{"escaped JSON in text", `body "{\"password\":\"hunter2\",\"n\":1}"`, `body "{\"password\":\"«[REDACTED:secret]»\",\"n\":1}"`},
	{"object in JSON in text", `got {"password":{"value":"hunt}er2","n":[1]},"id":7}`, `got {"password":«[REDACTED:secret]»,"id":7}`},
	{"object with an escaped quote", `got {"password":{"value":"hu\"nt}er2"},"id":7}`, `got {"password":«[REDACTED:secret]»,"id":7}`},
	{"object in escaped JSON", `"{\"password\":{\"value\":\"hunt}er2\"},\"id\":7}"`, `"{\"password\":«[REDACTED:secret]»,\"id\":7}"`},
	{"object in a Python dump", `{'password': {'value': 'hunt}er2'}, 'id': 7}`, `{'password': «[REDACTED:secret]», 'id': 7}`},
	{"apostrophe in a struct dump", "{Password:[it's hunter2] Port:1}", "{Password:«[REDACTED:secret]» Port:1}"},
	{"list in JSON in text", `got {"token":["abc","def"],"id":7}`, `got {"token":«[REDACTED:secret]»,"id":7}`},
	{"bytes in a struct dump", "{Password:[104 117 110] Port:5432}", "{Password:«[REDACTED:secret]» Port:5432}"},
	{"more behind the bracket", "password=[a]b,c", "password=«[REDACTED:secret]»,c"},
	{"list that is last in an object", `{"password":["a"]} {"n":1}`, `{"password":«[REDACTED:secret]»} {"n":1}`},
	{"bracket that is not closed", `password={"value":"hunter2`, `password=«[REDACTED:secret]»`},
	{"ODBC", "UID=app;PWD={hunt;er2};DB=x", "UID=app;PWD=«[REDACTED:secret]»;DB=x"},
	{"escaped quote in the value", `password="hun\"ter2" next`, `password="«[REDACTED:secret]»" next`},
	{"no closing quote", "password=\"hunter2 and more\nnext line", "password=\"«[REDACTED:secret]»\nnext line"},
	{"value inside an escaped string", `{\"text\":\"token=abc123\",\"n\":1}`, `{\"text\":\"token=«[REDACTED:secret]»\",\"n\":1}`},

	// Not a secret.
	{"empty value", `password="" port=5432`, `password="" port=5432`},
	{"no value", `{"password":null,"token":false}`, `{"password":null,"token":false}`},
	{"name without a value", "I forgot my password:\nplease reset it", "I forgot my password:\nplease reset it"},
	{"name that only contains a secret word", "token_count=1234 max_tokens=50 secret_arn=x", "token_count=1234 max_tokens=50 secret_arn=x"},
	{"word that ends in pass", "compass=north bypass: yes", "compass=north bypass: yes"},
	{"method and type", "ApiToken::parse() failed, SELECT token::text", "ApiToken::parse() failed, SELECT token::text"},
	{"hidden already", "password=******** token: ... passcode=\"***\"", "password=******** token: ... passcode=\"***\""},
	{"name in bold", "**Administrator password:** ask for it", "**Administrator password:** ask for it"},

	// A reference says where a secret is, and not what it is.
	{"expression in a workflow", "DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}\nnext: 1", "DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}\nnext: 1"},
	{"template", "Authorization: Bearer {{access_token}}", "Authorization: Bearer {{access_token}}"},
	{"template in quotes", `{"password": "{{ .Values.db.password }}", "token": "${API_TOKEN}"}`, `{"password": "{{ .Values.db.password }}", "token": "${API_TOKEN}"}`},
	{"variable", "DB_PASSWORD=${DB_PASSWORD} PORT=5432", "DB_PASSWORD=${DB_PASSWORD} PORT=5432"},
	{"field and method", "$token = $this->getToken('code'); $password = $config->db->password;", "$token = $this->getToken('code'); $password = $config->db->password;"},
	{"variable with a default", "PASSWORD=${DB_PASSWORD:-hunter2} next", "PASSWORD=«[REDACTED:secret]»} next"},
	{"more behind a reference", "password={{user}}hunter2 token=${USER}hunter2", "password=«[REDACTED:secret]» token=«[REDACTED:secret]»"},
	{"more behind a reference and a bracket", "password={{user}})hunter2 token=$a->b!hunter2", "password=«[REDACTED:secret]» token=«[REDACTED:secret]»"},
	{"random value in braces", "token={{" + fakeNonce + "}} token=${" + fakeNonce + "}", "token=«[REDACTED:secret]» token=«[REDACTED:secret]»}"},
	{"not certainly a reference", "password=$ecret1 token=<hunter2>", "password=«[REDACTED:secret]» token=«[REDACTED:secret]»"},

	// Markdown.
	{"code span", "send `Authorization: Bearer abc123def`, or `password=hunter2`.", "send `Authorization: Bearer «[REDACTED:bearer]»`, or `password=«[REDACTED:secret]»`."},
	{"code span with a bracket", "send `token: {abc123}`.", "send `token: «[REDACTED:secret]»`."},
	{"name and value in code spans", "`password`: `hunter2`, `token`: hun`ter2", "`password`: `«[REDACTED:secret]»`, `token`: «[REDACTED:secret]»"},
	{"code span that is not closed", "`password=hunter2 next\n`x`", "`password=«[REDACTED:secret]» next\n`x`"},
	{"key alone", "see https://tracker.example.com/browse?jql=project=PROJ&key=PROJ-1234", "see https://tracker.example.com/browse?jql=project=PROJ&key=PROJ-1234"},
	{"issue key", "issue_key=PROJ-1234 primary_key: 7", "issue_key=PROJ-1234 primary_key: 7"},
	{"key=value in prose", "the key=value pairs in values.yaml are wrong", "the key=value pairs in values.yaml are wrong"},

	// Headers.
	{"Authorization Bearer", "Authorization: Bearer " + fakeJWT, "Authorization: Bearer «[REDACTED:bearer]»"},
	{"Authorization Basic", "Authorization: Basic dXNlcjpodW50ZXIy", "Authorization: Basic «[REDACTED:basic]»"},
	{"Authorization with another scheme", "Authorization: Token hunter2xyz", "Authorization: Token «[REDACTED:secret]»"},
	{"Authorization with a word as the token", "Authorization: Bearer swordfish", "Authorization: Bearer «[REDACTED:bearer]»"},
	{"Authorization without a scheme", "authorization: abc123", "authorization: «[REDACTED:secret]»"},
	{"Authorization with parameters", `Authorization: AWS4-HMAC-SHA256 Credential=AK/2026, Signature=fe5f80`, `Authorization: AWS4-HMAC-SHA256 «[REDACTED:secret]»`},
	{"header in a command", `curl -H 'Authorization: Bearer abc123' https://api.example.com`, `curl -H 'Authorization: Bearer «[REDACTED:bearer]»' https://api.example.com`},
	{"x-api-key", "X-Api-Key: abc123", "X-Api-Key: «[REDACTED:secret]»"},
	{"Cookie", "Cookie: session=abc123; theme=dark\nHost: x", "Cookie: «[REDACTED:secret]»\nHost: x"},
	{"Set-Cookie", "Set-Cookie: session=abc123; HttpOnly", "Set-Cookie: «[REDACTED:secret]»"},
	{"cookie in a command", `curl -H "Cookie: a=1; b=2" https://api.example.com`, `curl -H "Cookie: «[REDACTED:secret]»" https://api.example.com`},
	{"token with a scheme", "token: Bearer abc123def", "token: Bearer «[REDACTED:bearer]»"},

	// Bearer and Basic without a header.
	{"Bearer", "called with Bearer abc123def456", "called with Bearer «[REDACTED:bearer]»"},
	{"Basic", "called with Basic dXNlcjpodW50ZXIy", "called with Basic «[REDACTED:basic]»"},
	{"Basic, cut off", "called with Basic dXNlcjpodW50Z", "called with Basic «[REDACTED:basic]»"},
	{"Basic, URL-safe", "called with Basic dXNlcjpoPz5-fn4_Pg==", "called with Basic «[REDACTED:basic]»"},
	{"Basic without a user", "called with Basic OmFiYzEyM2RlZg==", "called with Basic «[REDACTED:basic]»"},
	{"prose: Basic Operations", "Basic Operations, a Basic One-time code, basic JavaScript, a basic OpenAPI file", "Basic Operations, a Basic One-time code, basic JavaScript, a basic OpenAPI file"},
	{"prose: Bearer", "Bearer authentication failed, no bearer token-based access.", "Bearer authentication failed, no bearer token-based access."},
	{"prose: basic", "She needs basic training on the basic configuration.", "She needs basic training on the basic configuration."},

	// URLs.
	{"database URL", "connect: postgres://app:hunter2@db.example.com:5432/app?sslmode=require", "connect: postgres://app:«[REDACTED:url]»@db.example.com:5432/app?sslmode=require"},
	{"web URL", "https://user:s3cr3t@example.com/path", "https://user:«[REDACTED:url]»@example.com/path"},
	{"no user", "redis://:hunter2@cache:6379/0", "redis://:«[REDACTED:url]»@cache:6379/0"},
	{"password with an at", "postgres://app:hunt@er2@db:5432/x", "postgres://app:«[REDACTED:url]»@db:5432/x"},
	{"password with a slash", "postgres://app:hunt/er2@db:5432/x", "postgres://app:«[REDACTED:url]»@db:5432/x"},
	{"password with a less-than", `postgres://app:hunt<er2@db:5432/x next`, `postgres://app:«[REDACTED:url]»@db:5432/x next`},
	{"password with a quote", `postgres://app:hunt'er2@db:5432/x next`, `postgres://app:«[REDACTED:url]»@db:5432/x next`},
	{"password with a double quote", `postgres://app:hunt"er2@db:5432/x next`, `postgres://app:«[REDACTED:url]»@db:5432/x next`},
	{"password with an escaped quote", `postgres://app:hunt\"er2@db:5432/x next`, `postgres://app:«[REDACTED:url]»@db:5432/x next`},
	{"password with a backslash", `postgres://app:hunt\er2@db:5432/x next`, `postgres://app:«[REDACTED:url]»@db:5432/x next`},
	{"password with a hash", `postgres://app:12#er2@db:5432/x next`, `postgres://app:«[REDACTED:url]»@db:5432/x next`},
	{"password with a question mark", `postgres://app:hunt?er2@db:5432/x next`, `postgres://app:«[REDACTED:url]»@db:5432/x next`},
	{"password with digits and a quote", `postgres://app:12'er2@db:5432/x next`, `postgres://app:«[REDACTED:url]»@db:5432/x next`},
	{"password with a quote in front", `postgres://app:'hunter2@db:5432/x next`, `postgres://app:«[REDACTED:url]»@db:5432/x next`},
	{"user with a domain", `sqlserver://CORP\nick:hunter2@db/x`, `sqlserver://CORP\nick:«[REDACTED:url]»@db/x`},
	{"MySQL for Go, password with a quote", `app:hunt"er2@tcp(db:3306)/x`, `app:«[REDACTED:url]»@tcp(db:3306)/x`},
	{"several hosts", "mongodb://app:hunter2@a:1,b:2/x", "mongodb://app:«[REDACTED:url]»@a:1,b:2/x"},
	{"user named token", "https://token:hunter2@git.example.com/x", "https://token:«[REDACTED:url]»@git.example.com/x"},
	{"MySQL for Go", "app:hunter2@tcp(db:3306)/x", "app:«[REDACTED:url]»@tcp(db:3306)/x"},
	{"MySQL for Go, with a token in the user", "ci_" + fakeGitHub + ":hunter2@tcp(db)/x", "ci_«[REDACTED:github]»:«[REDACTED:url]»@tcp(db)/x"},
	{"ordinary URL", "https://tracker.example.com/browse/PROJ-1234", "https://tracker.example.com/browse/PROJ-1234"},
	{"user without a password", "postgres://app@db:5432/x", "postgres://app@db:5432/x"},
	{"port, and an at further on", "https://example.com:8080/u?mail=ann@example.com", "https://example.com:8080/u?mail=ann@example.com"},
	{"IPv6, and an at further on", "http://[::1]/u?mail=ann@example.com", "http://[::1]/u?mail=ann@example.com"},
	{"e-mail further on in JSON", `{"a":"http://host","b":"http://host:80","c":"http://[::1]","d":"http://host/p","mail":"ann@example.com"}`, `{"a":"http://host","b":"http://host:80","c":"http://[::1]","d":"http://host/p","mail":"ann@example.com"}`},
	{"e-mail further on in escaped JSON", `{\"a\":\"http://host:80\",\"mail\":\"ann@example.com\"} http://host:80\nann@example.com`, `{\"a\":\"http://host:80\",\"mail\":\"ann@example.com\"} http://host:80\nann@example.com`},
	{"e-mail further on in XML", "<url>http://host:80</url><mail>ann@example.com</mail>", "<url>http://host:80</url><mail>ann@example.com</mail>"},
	{"e-mail and time", "ann@example.com wrote at 10:15: see http://example.com", "ann@example.com wrote at 10:15: see http://example.com"},

	// Sign-in links.
	{"OAuth code", "https://app.example.com/cb?code=4f0AX4XfWhSomeLongCode77&x=1", "https://app.example.com/cb?code=«[REDACTED:oauth]»&x=1"},
	{"OAuth state", "https://login.example.com/authorize?client_id=abc&state=" + fakeNonce + "&response_type=code", "https://login.example.com/authorize?client_id=abc&state=«[REDACTED:oauth]»&response_type=code"},
	{"signed URL", "https://files.example.com/f?sv=2026&sig=abcDEF123%2Bxyz456ABC%3D", "https://files.example.com/f?sv=2026&sig=«[REDACTED:signature]»"},
	{"OAuth code in XML and JSON", `<code>` + fakeNonce + `</code> {"code": "` + fakeNonce + `"} {\"code\":\"` + fakeNonce + `\"}`, `<code>«[REDACTED:oauth]»</code> {"code": "«[REDACTED:oauth]»"} {\"code\":\"«[REDACTED:oauth]»\"}`},
	{"secret inside a code", `code={"password":"hunter2"} state=token=abc123`, `code={"password":"«[REDACTED:secret]»"} state=token=«[REDACTED:secret]»`},
	{"code behind an ordinary one", "code=not-a-secret-one:code=" + fakeNonce, "code=not-a-secret-one:code=«[REDACTED:oauth]»"},
	{"short state and code", "state=open code=404 code: ERR_CONNECTION_REFUSED", "state=open code=404 code: ERR_CONNECTION_REFUSED"},

	// Known formats, with nothing around them that says what they are.
	{"private key", "key:\n" + fakePEM + "\ndone", "key:\n«[REDACTED:private-key]»\ndone"},
	{"private key that is cut off", "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBg", "«[REDACTED:private-key]»"},
	{"public key", "-----BEGIN PUBLIC KEY-----\nMIIBIjANBg\n-----END PUBLIC KEY-----", "-----BEGIN PUBLIC KEY-----\nMIIBIjANBg\n-----END PUBLIC KEY-----"},
	{"JWT", "got " + fakeJWT + " back", "got «[REDACTED:jwt]» back"},
	{"encrypted JWT", "got " + fakeJWE + " back", "got «[REDACTED:jwt]» back"},
	{"GitHub", "leaked " + fakeGitHub, "leaked «[REDACTED:github]»"},
	{"GitHub fine-grained", "leaked " + fakeGitHubPAT, "leaked «[REDACTED:github]»"},
	{"GitHub app, since 2026", "leaked " + fakeGitHubApp + " ok", "leaked «[REDACTED:github]» ok"},
	{"GitHub token as the user", "https://" + fakeGitHub + "@github.com/x/y", "https://«[REDACTED:github]»@github.com/x/y"},
	{"GitLab", "leaked " + fakeGitLab, "leaked «[REDACTED:gitlab]»"},
	{"Atlassian", "leaked " + fakeAtlassian, "leaked «[REDACTED:atlassian]»"},
	{"Slack bot", "leaked " + fakeSlack, "leaked «[REDACTED:slack]»"},
	{"Slack app", "leaked " + fakeSlackApp, "leaked «[REDACTED:slack]»"},
	{"Slack webhook", "post to " + fakeSlackHook + " now", "post to https://«[REDACTED:slack]» now"},
	{"AWS", "user " + fakeAWS + " failed", "user «[REDACTED:aws]» failed"},
	{"Google", "leaked " + fakeGoogle, "leaked «[REDACTED:google]»"},
	{"Google client secret", "leaked " + fakeGoogleSec, "leaked «[REDACTED:google]»"},
	{"Stripe", "leaked " + fakeStripe, "leaked «[REDACTED:stripe]»"},
	{"Stripe webhook", "leaked " + fakeStripeHk, "leaked «[REDACTED:stripe]»"},
	{"OpenAI", "leaked " + fakeOpenAI, "leaked «[REDACTED:openai]»"},
	{"Anthropic", "leaked " + fakeAnthropic, "leaked «[REDACTED:anthropic]»"},
	{"npm", "leaked " + fakeNPM, "leaked «[REDACTED:npm]»"},
	{"Azure", "leaked " + fakeAzure, "leaked «[REDACTED:azure]»"},

	{"one behind the other", fakeGoogle + fakeSlack, "«[REDACTED:google]»«[REDACTED:slack]»"},
	{"behind an underscore", "ci_" + fakeGitLab + " ci_" + fakeAWS, "ci_«[REDACTED:gitlab]» ci_«[REDACTED:aws]»"},
	{"behind an escaped new line", `one\n` + fakeAWS + `\n` + fakeAnthropic, `one\n«[REDACTED:aws]»\n«[REDACTED:anthropic]»`},
	{"name behind an escaped new line", `one\npass=hunter2 C:\token=abc123`, `one\npass=«[REDACTED:secret]» C:\token=«[REDACTED:secret]»`},
	{"header behind an escaped new line", `one\nBearer abc123def456`, `one\nBearer «[REDACTED:bearer]»`},
	{"card behind an escaped new line", `one\n4111111111111111 x`, `one\n«[REDACTED:card]»1111 x`},
	{"middle of a word", "task-ant-colony-optimization-algorithm risk-admin-team-of-the-company", "task-ant-colony-optimization-algorithm risk-admin-team-of-the-company"},

	// Cards. These are the test numbers the card networks publish.
	{"card", "card 4111 1111 1111 1111 declined", "card «[REDACTED:card]»1111 declined"},
	{"card, hyphens", "4012-8888-8888-1881", "«[REDACTED:card]»1881"},
	{"card, no spaces", "pay 5555555555554444.", "pay «[REDACTED:card]»4444."},
	{"American Express", "3782 822463 10005", "«[REDACTED:card]»0005"},
	{"card, then expiry", "4111 1111 1111 1111 12/27", "«[REDACTED:card]»1111 12/27"},
	{"card, then CVV", "4111 1111 1111 1111 123", "«[REDACTED:card]»1111 123"},
	{"number, then card", "item 2 4111 1111 1111 1111", "item 2 «[REDACTED:card]»1111"},
	{"two cards", "4111 1111 1111 1111 4012 8888 8888 1881", "«[REDACTED:card]»1111 «[REDACTED:card]»1881"},
	{"card in odd groups", "411111111111 1111", "«[REDACTED:card]»1111"},
	{"card in odd groups, next to others", "411111111111 1111 4012 8888 8888 1881 41 11111111111111", "«[REDACTED:card]»1111 «[REDACTED:card]»1881 «[REDACTED:card]»1111"},
	{"wrong check digit", "ref 4111111111111112 ok", "ref 4111111111111112 ok"},
	{"order number", "order 1234567890123 shipped", "order 1234567890123 shipped"},
	{"timestamp with a right check digit", "message 1761649100001", "message 1761649100001"},
	{"no card starts like this", "id 9999999999999995", "id 9999999999999995"},
	{"part of a word", "x4111111111111111 4111111111111111y", "x4111111111111111 4111111111111111y"},
	{"decimal", "0.4111111111111111", "0.4111111111111111"},
}

func TestString(t *testing.T) {
	r := redact.New()
	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			if got := r.String(tc.in); got != tc.want {
				t.Errorf("String(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

// A text can pass through more than once: in a log line and then in a database.
// The second time must not change what the first one left.
func TestString_ASecondPassChangesNothing(t *testing.T) {
	r := redact.New()
	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			if got := r.String(tc.want); got != tc.want {
				t.Errorf("String(%q) = %q, want it unchanged", tc.want, got)
			}
		})
	}
}
