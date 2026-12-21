-- dokploy_auth.lua: Invoked ONLY on routes with basicAuth or forwardAuth middlewares.
-- All other routes stay 100% inside HAProxy's native C fast path.

local AUTH_ENDPOINT = "http://127.0.0.1:9401"

local function load_internal_token()
    local f = io.open("/var/run/haproxy/internal.token", "r")
    if f then
        local content = f:read("*a")
        f:close()
        if content then
            local trimmed = string.gsub(content, "%s+", "")
            if trimmed ~= "" then
                return trimmed
            end
        end
    end
    return os.getenv("DOKPLOY_INTERNAL_AUTH_TOKEN") or ""
end

local INTERNAL_TOKEN = load_internal_token()

local HOP_BY_HOP = {
    ["connection"] = true,
    ["keep-alive"] = true,
    ["proxy-authenticate"] = true,
    ["proxy-authorization"] = true,
    ["te"] = true,
    ["trailer"] = true,
    ["transfer-encoding"] = true,
    ["upgrade"] = true,
    ["content-length"] = true,
    ["host"] = true,
    ["x-dokploy-internal-token"] = true,
    ["x-dokploy-client-ip"] = true,
    ["x-dokploy-scheme"] = true,
    ["x-dokploy-host"] = true,
}

local function url_encode(str)
    if not str then return "" end
    return (string.gsub(tostring(str), "([^%w%-%_%.%~])", function(c)
        return string.format("%%%02X", string.byte(c))
    end))
end

local function first_header_val(v)
    if type(v) ~= "table" then return v end
    if v[0] ~= nil then return v[0] end
    return v[1]
end

local function all_header_vals(v)
    if type(v) ~= "table" then
        return { tostring(v) }
    end
    local out = {}
    if v[0] ~= nil then
        local i = 0
        while v[i] ~= nil do
            table.insert(out, tostring(v[i]))
            i = i + 1
        end
    else
        for _, item in ipairs(v) do
            table.insert(out, tostring(item))
        end
    end
    return out
end

local MAX_REPLY_BODY = 8192
local MAX_REPLY_HEADERS = 20
local MAX_REPLY_HEADER_BYTES = 4608

local FRAMING_HEADERS = {
    ["connection"] = true,
    ["keep-alive"] = true,
    ["proxy-authenticate"] = true,
    ["proxy-authorization"] = true,
    ["te"] = true,
    ["trailer"] = true,
    ["transfer-encoding"] = true,
    ["upgrade"] = true,
    ["content-length"] = true,
    ["host"] = true,
}

local function send_response(txn, status, headers, body)
    local reply = txn:reply()
    reply:set_status(status)
    if headers then
        local hdr_count = 0
        local hdr_bytes = 0
        local emitted = {}
        local function add_hdr_key(k, v)
            if not v or emitted[k] then return end
            emitted[k] = true
            for _, item in ipairs(all_header_vals(v)) do
                if hdr_count >= MAX_REPLY_HEADERS then
                    break
                end
                local entry_len = #k + #item + 4
                if hdr_bytes + entry_len > MAX_REPLY_HEADER_BYTES then
                    break
                end
                reply:add_header(k, item)
                hdr_count = hdr_count + 1
                hdr_bytes = hdr_bytes + entry_len
            end
        end
        -- Emit critical auth/redirect headers deterministically before Set-Cookie/remaining headers.
        for _, prio in ipairs({ "location", "Location", "content-type", "Content-Type", "www-authenticate", "WWW-Authenticate", "retry-after", "Retry-After" }) do
            if headers[prio] ~= nil then
                add_hdr_key(prio, headers[prio])
            end
        end
        for k, v in pairs(headers) do
            add_hdr_key(k, v)
        end
    end
    if body and #body > 0 then
        if #body > MAX_REPLY_BODY then
            body = string.sub(body, 1, MAX_REPLY_BODY)
        end
        reply:set_body(body)
    end
    txn:done(reply)
end

local function run_basic_auth(txn, mw_name)
    local httpclient = core.httpclient()
    local auth_hdr = txn.sf:req_hdr("Authorization") or ""

    local req_headers = {
        ["authorization"] = { auth_hdr },
    }
    if INTERNAL_TOKEN ~= "" then
        req_headers["x-dokploy-internal-token"] = { INTERNAL_TOKEN }
    end

    local res = httpclient:get({
        url = AUTH_ENDPOINT .. "/internal/basic-auth?mw=" .. url_encode(mw_name),
        headers = req_headers,
        timeout = 5000,
    })

    if not res or type(res.status) ~= "number" or res.status <= 0 or res.status == 503 or res.status == 403 then
        send_response(txn, 503, {
            ["Content-Type"] = "text/plain",
            ["Retry-After"] = "2",
        }, "503 Auth service busy\n")
        return
    end

    if res.status ~= 200 then
        local realm = "Dokploy"
        if res.headers and res.headers["x-auth-realm"] then
            realm = first_header_val(res.headers["x-auth-realm"]) or realm
        end
        send_response(txn, 401, {
            ["WWW-Authenticate"] = 'Basic realm="' .. realm .. '"',
            ["Content-Type"] = "text/plain",
        }, "401 Unauthorized\n")
        return
    end

    if res.headers then
        local rm = res.headers["x-dokploy-remove-header"]
        if rm and first_header_val(rm) == "true" then
            txn.http:req_del_header("Authorization")
        end
        local hf = res.headers["x-dokploy-header-field"]
        local user = res.headers["x-dokploy-auth-user"]
        if hf and user then
            local field_name = first_header_val(hf)
            local user_val = first_header_val(user)
            if field_name and field_name ~= "" and user_val then
                txn.http:req_set_header(field_name, user_val)
            end
        end
    end
end

core.register_action("dokploy_basic_auth", { "http-req" }, function(txn, mw_name)
    local ok, err = pcall(run_basic_auth, txn, mw_name)
    if not ok then
        core.log(core.err, "dokploy_basic_auth failed closed: " .. tostring(err))
        pcall(send_response, txn, 503, {
            ["Content-Type"] = "text/plain",
            ["Retry-After"] = "2",
        }, "503 Auth service error\n")
    end
end, 1)

local function run_forward_auth(txn, mw_name, err_mode)
    local httpclient = core.httpclient()
    local req_headers = {}

    local incoming = txn.http:req_get_headers()
    if incoming then
        for k, vals in pairs(incoming) do
            local lk = string.lower(k)
            if not HOP_BY_HOP[lk] then
                req_headers[lk] = all_header_vals(vals)
            end
        end
    end

    req_headers["x-forwarded-method"] = { txn.sf:method() or "GET" }
    req_headers["x-forwarded-uri"]    = { txn.sf:pathq() or txn.sf:path() or "/" }
    -- Pass both frontend-sanitized X-Forwarded-* headers and direct peer/listener metadata
    -- so Go auth server can honor trustForwardHeader faithfully without client spoofing.
    req_headers["x-dokploy-scheme"]    = { txn.get_var(txn, "txn.scheme") or "http" }
    req_headers["x-dokploy-client-ip"] = { txn.sf:src() or "" }
    req_headers["x-dokploy-host"]      = { txn.sf:req_fhdr("Host") or "" }
    if not req_headers["x-forwarded-proto"] then
        req_headers["x-forwarded-proto"] = req_headers["x-dokploy-scheme"]
    end
    if not req_headers["x-forwarded-host"] then
        req_headers["x-forwarded-host"] = req_headers["x-dokploy-host"]
    end
    if not req_headers["x-forwarded-for"] then
        req_headers["x-forwarded-for"] = req_headers["x-dokploy-client-ip"]
    end
    if INTERNAL_TOKEN ~= "" then
        req_headers["x-dokploy-internal-token"] = { INTERNAL_TOKEN }
    end

    local res = httpclient:get({
        url = AUTH_ENDPOINT .. "/internal/forward-auth?mw=" .. url_encode(mw_name) .. "&errors=" .. url_encode(err_mode or "none"),
        headers = req_headers,
        timeout = 10000,
    })

    if not res or type(res.status) ~= "number" or res.status <= 0 then
        send_response(txn, 502, { ["Content-Type"] = "text/plain" }, "502 ForwardAuth unavailable\n")
        return
    end

    if res.status >= 200 and res.status < 300 then
        if res.headers then
            -- First strip any client-supplied headers that match authResponseHeaders / authResponseHeadersRegex
            local del_hdr = res.headers["x-dokploy-del-headers"]
            if del_hdr then
                local csv = first_header_val(del_hdr) or ""
                for name in string.gmatch(csv, "([^,]+)") do
                    local lname = string.lower(name)
                    if name ~= "" and not FRAMING_HEADERS[lname] and string.sub(lname, 1, 10) ~= "x-dokploy-" then
                        txn.http:req_del_header(name)
                    end
                end
            end
            -- Then copy all verified response header values returned by the auth service
            for k, v in pairs(res.headers) do
                if string.sub(k, 1, 12) == "x-copy-back-" then
                    local orig_name = string.sub(k, 13)
                    local lorig = string.lower(orig_name)
                    if orig_name ~= "" and not FRAMING_HEADERS[lorig] and string.sub(lorig, 1, 10) ~= "x-dokploy-" then
                        local vals = all_header_vals(v)
                        if #vals > 0 then
                            txn.http:req_del_header(orig_name)
                            for _, item in ipairs(vals) do
                                txn.http:req_add_header(orig_name, item)
                            end
                        end
                    end
                end
            end
        end
        return
    end

    local resp_headers = {}
    if res.headers then
        for k, v in pairs(res.headers) do
            local lk = string.lower(k)
            if lk ~= "content-length" and lk ~= "transfer-encoding" and lk ~= "connection" and lk ~= "date" then
                local vals = all_header_vals(v)
                if #vals > 0 then
                    resp_headers[k] = vals
                end
            end
        end
    end
    send_response(txn, res.status, resp_headers, res.body or "")
end

core.register_action("dokploy_forward_auth", { "http-req" }, function(txn, mw_name, err_mode)
    local ok, err = pcall(run_forward_auth, txn, mw_name, err_mode)
    if not ok then
        core.log(core.err, "dokploy_forward_auth failed closed: " .. tostring(err))
        pcall(send_response, txn, 502, { ["Content-Type"] = "text/plain" }, "502 ForwardAuth error\n")
    end
end, 2)
