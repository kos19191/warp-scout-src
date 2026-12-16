-- luasrc/luci/controller/wilyscout.lua — WilyScout внутри LuCI,
-- как luci-app-podkop: пункт меню «Сервисы → WilyScout», без
-- отдельного порта. Контроллер проксирует запросы на локальный
-- wilyscoutd (127.0.0.1:8088), панель открывается на том же порту,
-- что и весь веб-интерфейс роутера.
module("luci.controller.wilyscout", package.seeall)

local http = require "luci.http"
local nixio = require "nixio"

function index()
	entry({"admin", "services", "wilyscout"}, call("action_proxy"),
	      _("WilyScout"), 60).leaf = true
end

function action_proxy(...)
	local args = {...}
	local path = "/"
	if #args > 0 then
		path = "/" .. table.concat(args, "/")
	end

	local method = http.request.env.REQUEST_METHOD or "GET"
	local body = nil
	if method ~= "GET" and method ~= "HEAD" then
		body = http.request.content()
	end

	local sock = nixio.socket("inet", "stream")
	if not sock then
		http.status(502, "Bad Gateway")
		http.write("Не удалось создать сокет для wilyscoutd")
		return
	end
	sock:settimeout(20)
	if not sock:connect("127.0.0.1", 8088) then
		sock:close()
		http.status(502, "Bad Gateway")
		http.write("Панель wilyscoutd недоступна (127.0.0.1:8088). "
			.. "Демон запущен? Проверьте: /etc/init.d/wilyscout status")
		return
	end

	local qs = http.request.env.QUERY_STRING
	local req = method .. " " .. path .. (qs and ("?" .. qs) or "")
		.. " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"

	local tok = http.request.env.HTTP_X_TOKEN
	if tok and tok ~= "" then
		req = req .. "X-Token: " .. tok .. "\r\n"
	end
	if body then
		req = req .. "Content-Length: " .. #body .. "\r\n"
		local ct = http.request.env.CONTENT_TYPE
		if ct then req = req .. "Content-Type: " .. ct .. "\r\n" end
	end
	req = req .. "\r\n"

	sock:send(req)
	if body then sock:send(body) end

	local chunks = {}
	while true do
		local data = sock:read(4096)
		if not data or data == "" then break end
		chunks[#chunks + 1] = data
	end
	sock:close()

	local resp = table.concat(chunks)
	local sep = resp:find("\r\n\r\n", 1, true)
	if not sep then
		http.status(502, "Bad Gateway")
		http.write("Пустой ответ wilyscoutd")
		return
	end

	local head = resp:sub(1, sep - 1)
	local content = resp:sub(sep + 4)
	local code = tonumber(head:match("^HTTP/%d%.%d%s+(%d+)")) or 200
	http.status(code, "OK")

	for line in head:gmatch("[^\r\n]+") do
		local k, v = line:match("^([%w%-]+)%s*:%s*(.+)$")
		if k then
			local lk = k:lower()
			-- статус и hop-by-hop заголовки не повторяем
			if lk ~= "status" and lk ~= "connection"
			   and lk ~= "content-length"
			   and lk ~= "transfer-encoding" then
				http.header(k, v)
			end
		end
	end
	http.write(content)
end
