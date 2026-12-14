-- Copyright (c) 2026, The Trusted Domain Project.  All rights reserved.

-- Regression test for CVE-2026-101277: the Authentication-Results field
-- must not report an algorithm that was never parsed out of the
-- signature, and a quoted-string i= containing "@" must not be treated
-- as an identity mismatch.

mt.echo("*** identity/algorithm reporting test")

-- setup
if TESTSOCKET ~= nil then
	sock = TESTSOCKET
else
	sock = "unix:" .. mt.getcwd() .. "/t-verify-ss-no-alg.sock"
end
binpath = mt.getcwd() .. "/.."
if os.getenv("srcdir") ~= nil then
	mt.chdir(os.getenv("srcdir"))
end

-- try to start the filter
mt.startfilter(binpath .. "/opendkim", "-x", "t-verify-ss-no-alg.conf",
               "-p", sock)

local function send_message(sig, from, label)
	local conn
	local ar
	local found

	conn = mt.connect(sock, 40, 0.25)
	if conn == nil then
		error("mt.connect() failed")
	end

	if mt.conninfo(conn, "localhost", "127.0.0.1") ~= nil then
		error("mt.conninfo() failed")
	end
	if mt.getreply(conn) ~= SMFIR_CONTINUE then
		error("mt.conninfo() unexpected reply")
	end

	mt.macro(conn, SMFIC_MAIL, "i", "t-verify-ss-no-alg")
	if mt.mailfrom(conn, "user@example.com") ~= nil then
		error("mt.mailfrom() failed")
	end
	if mt.getreply(conn) ~= SMFIR_CONTINUE then
		error("mt.mailfrom() unexpected reply")
	end

	if mt.header(conn, "DKIM-Signature", sig) ~= nil then
		error("mt.header(DKIM-Signature) failed")
	end
	if mt.getreply(conn) ~= SMFIR_CONTINUE then
		error("mt.header(DKIM-Signature) unexpected reply")
	end
	if mt.header(conn, "From", from) ~= nil then
		error("mt.header(From) failed")
	end
	if mt.getreply(conn) ~= SMFIR_CONTINUE then
		error("mt.header(From) unexpected reply")
	end
	if mt.header(conn, "Subject", "identity test") ~= nil then
		error("mt.header(Subject) failed")
	end
	if mt.getreply(conn) ~= SMFIR_CONTINUE then
		error("mt.header(Subject) unexpected reply")
	end

	if mt.eom(conn) ~= nil then
		error("mt.eom() failed")
	end
	if mt.getreply(conn) ~= SMFIR_ACCEPT then
		error("mt.eom() unexpected reply")
	end

	if mt.eom_check(conn, MT_HDRINSERT, "Authentication-Results") or
	   mt.eom_check(conn, MT_HDRADD, "Authentication-Results") then
		ar = mt.getheader(conn, "Authentication-Results", 0)
		if ar == nil then
			error("no Authentication-Results header")
		end
		return ar
	end

	error("no Authentication-Results header was added")
end

local bh = "3VWGQGY+cSNYd1MGM+X6hRXU0stl8JCaQtl4mbX/j2I="
local b = "RNAhx6cV5AeZWJDEJG1hROdvCukhJnokhI9oABHwAyUAzC6MDntoH4PrS2jS7HGw2" ..
          "D7pU4yLGrlNsGlK8JvqizYNHl+v9+B6OnWAgzkgTimWTqBCYwo8X01N6hqoXDAm8hC" ..
          "RUpmeJvC84K5/nHHLASCb4W1PC2R4VkxUoyVnlYE="

-- 1: the i= domain does not match d=, so a= is never parsed.
--    header.a must be absent (the old code reported rsa-sha1).
ar = send_message(
	"v=1; a=rsa-sha256; c=simple/simple; d=example.com; s=test;" ..
	" i=user@evil.example; h=From:Subject; bh=" .. bh .. ";" ..
	" b=" .. b,
	"user@example.com", "mismatch")
mt.echo("mismatch AR: " .. ar)
if string.find(ar, "header%.a=") ~= nil then
	error("header.a reported for an unparsed signature")
end

-- 2: quoted-string local part containing "@" is a valid identity; the
--    signature reaches key handling and a=rsa-sha256 must be reported.
ar = send_message(
	"v=1; a=rsa-sha256; c=simple/simple; d=example.com; s=test;" ..
	" i=\"x@y\"@example.com; h=From:Subject; bh=" .. bh .. ";" ..
	" b=" .. b,
	"user@example.com", "quoted")
mt.echo("quoted AR: " .. ar)
if string.find(ar, "header%.a=rsa%-sha256") == nil then
	error("quoted i= did not reach the algorithm")
end
if string.find(ar, "header%.a=rsa%-sha1[^2]") ~= nil then
	error("rsa-sha1 reported for an rsa-sha256 signature")
end

mt.echo("*** identity/algorithm reporting test PASSED")
