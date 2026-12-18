-- luasrc/luci/controller/wilyscout.lua — WilyScout внутри LuCI,
-- как luci-app-podkop: пункт меню «Сервисы → WilyScout», без
-- отдельного порта. Контроллер проксирует запросы на локальный
-- wilyscoutd (127.0.0.1:8088), панель открывается на том же порту,
-- что и весь веб-интерфейс роутера.
--
-- ВАЖНО: в LuCI ≥23.05 (ucode-мост) у luci.http НЕТ поля request —
-- CGI-окружение читаем через os.getenv(), тело запроса — через
-- http.content() (если есть) или напрямую со stdin.
module("luci.controller.wilyscout", package.seeall)

local http = require "luci.http"
local nixio = require "nixio"

function index()
	entry({"admin", "services", "wilyscout"}, call("action_root"),
	      _("WilyScout"), 60).leaf = true
end

-- Корневой URL — это СТРАНИЦА внутри layout LuCI (шапка, меню слева,
-- как у подкопа): view подключает header/footer сам. Всё, что идёт дальше
-- (/p/… внутри iframe и /api/…), — сырой прокси к демону.
function action_root(...)
	local args = {...}
	if #args == 0 or (#args == 1 and (args[1] == "" or args[1] == "p")) then
		if #args == 1 and args[1] == "p" then
			-- /p — сама панель (для iframe)
			action_proxy()
			return
		end
		local template = require "luci.template"
		template.render("wilyscout/index", {})
		return
	end
	if args[1] == "p" then
		table.remove(args, 1)
	end
	action_proxy(unpack(args))
end

-- panel_token из /etc/config/wilyscout (формат демона: option key 'value')
local function cfg_token()
	local f = io.open("/etc/config/wilyscout", "r")
	if not f then return "" end
	local s = f:read("*a")
	f:close()
	if not s then return "" end
	return s:match("option%s+panel_token%s+'([^']*)'")
		or s:match("option%s+panel_token%s+(%S+)")
		or ""
end

local function error_out(code, msg)
	http.status(code, "Error")
	if type(http.prepare_content) == "function" then
		http.prepare_content("text/plain; charset=utf-8")
	end
	http.write(msg)
end

function action_proxy(...)
	local args = {...}
	local path = "/"
	if #args > 0 then
		path = "/" .. table.concat(args, "/")
	end

	local method = os.getenv("REQUEST_METHOD") or "GET"
	local qs = os.getenv("QUERY_STRING")
	local ct = os.getenv("CONTENT_TYPE")

	local body = nil
	if method ~= "GET" and method ~= "HEAD" then
		if type(http.content) == "function" then
			body = http.content()
		else
			local len = tonumber(os.getenv("CONTENT_LENGTH") or "0") or 0
			if len > 0 then body = io.stdin:read(len) end
		end
		if body == "" then body = nil end
	end

	local sock = nixio.socket("inet", "stream")
	if not sock then
		error_out(502, "Не удалось создать сокет для wilyscoutd")
		return
	end
	-- в nixio нет метода settimeout — таймауты через setopt (секунды)
	pcall(function()
		sock:setopt("socket", "rcvtimeo", 20)
		sock:setopt("socket", "sndtimeo", 20)
	end)
	if not sock:connect("127.0.0.1", 8088) then
		sock:close()
		error_out(502, "Панель wilyscoutd недоступна (127.0.0.1:8088). "
			.. "Демон запущен? Проверьте: /etc/init.d/wilyscout status")
		return
	end

	local req = method .. " " .. path
		.. (qs and qs ~= "" and ("?" .. qs) or "")
		.. " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"

	-- Токен панели берём из конфига и подставляем сами: внутри LuCI
	-- пользователь уже аутентифицирован, второй пароль не нужен.
	-- Это же гарантирует, что браузеру никогда не придётся отвечать на prompt.
	local ptok = cfg_token()
	if ptok ~= "" then
		req = req .. "X-Token: " .. ptok .. "\r\n"
	end
	if body then
		req = req .. "Content-Length: " .. #body .. "\r\n"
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
		error_out(502, "Пустой ответ wilyscoutd")
		return
	end

	local head = resp:sub(1, sep - 1)
	local content = resp:sub(sep + 4)
	local code = tonumber(head:match("^HTTP/%d%.%d%s+(%d+)")) or 200
	local reason = head:match("^HTTP/%d%.%d%s+%d+%s+([^\r\n]+)") or "OK"
	http.status(code, reason)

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
