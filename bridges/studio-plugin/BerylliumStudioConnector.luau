--!strict
-- Beryllium Studio Connector Plugin (getBe.org · GPL-3.0)
-- Talks directly to Beryllium's `http://127.0.0.1:7780` Plug using `CompactHeader` (8B + LZ4) or `Raw`.

local HttpService = game:GetService("HttpService")
local LogService = game:GetService("LogService")
local RunService = game:GetService("RunService")
local Players = game:GetService("Players")
local ServerScriptService = game:GetService("ServerScriptService")

local BASE_URL = "http://127.0.0.1:7780"
local COMPACT_MAGIC = 0x4245
local CH_CONTROL = 0
local CH_EXECUTE = 1
local CH_CONSOLE = 2

local toolbar = plugin:CreateToolbar("Beryllium")
local toggleBtn = toolbar:CreateButton(
	"BerylliumBridge",
	"Connect / Disconnect Beryllium Workstation (http://127.0.0.1:7780)",
	"rbxasset://textures/StudioToolbox/AssetPreview/play.png",
	"Beryllium"
)

local connected = false
local logConn: RBXScriptConnection? = nil

-- Pure-Luau LZ4 block decompressor (matches `lz4_flex::block` format used by `beryllium-plug`)
local function lz4DecompressBlock(src: buffer, srcStart: number, uncompressedLen: number): string
	local out = buffer.create(uncompressedLen)
	local sPos = srcStart
	local sLen = buffer.len(src)
	local dPos = 0

	while sPos < sLen do
		local token = buffer.readu8(src, sPos)
		sPos += 1

		local litLen = bit32.rshift(token, 4)
		if litLen == 15 then
			while sPos < sLen do
				local extra = buffer.readu8(src, sPos)
				sPos += 1
				litLen += extra
				if extra ~= 255 then
					break
				end
			end
		end

		if litLen > 0 then
			buffer.copy(out, dPos, src, sPos, litLen)
			sPos += litLen
			dPos += litLen
		end

		if sPos >= sLen then
			break
		end

		local offset = buffer.readu16(src, sPos)
		sPos += 2
		if offset == 0 or offset > dPos then
			error("Invalid LZ4 match offset")
		end

		local matchLen = bit32.band(token, 0x0F) + 4
		if bit32.band(token, 0x0F) == 15 then
			while sPos < sLen do
				local extra = buffer.readu8(src, sPos)
				sPos += 1
				matchLen += extra
				if extra ~= 255 then
					break
				end
			end
		end

		local copyFrom = dPos - offset
		for i = 0, matchLen - 1 do
			buffer.writeu8(out, dPos, buffer.readu8(out, copyFrom + i))
			dPos += 1
		end
	end

	return buffer.readstring(out, 0, dPos)
end

local function packCompactFrame(channel: number, meta: number, payloadStr: string): string
	local hdr = buffer.create(8 + #payloadStr)
	buffer.writeu16(hdr, 0, COMPACT_MAGIC)
	buffer.writeu8(hdr, 2, 0x10) -- version 1, flags 0
	buffer.writeu8(hdr, 3, 0x00) -- codec = None
	buffer.writeu16(hdr, 4, channel)
	buffer.writeu16(hdr, 6, meta)
	if #payloadStr > 0 then
		buffer.writestring(hdr, 8, payloadStr)
	end
	return buffer.tostring(hdr)
end

local function unpackFrame(rawBody: string): (number, number, string)
	if #rawBody >= 8 then
		local b = buffer.fromstring(rawBody)
		local magic = buffer.readu16(b, 0)
		local version = bit32.rshift(buffer.readu8(b, 2), 4)
		if magic == COMPACT_MAGIC and version == 1 then
			local codec = buffer.readu8(b, 3)
			local channel = buffer.readu16(b, 4)
			local meta = buffer.readu16(b, 6)
			if codec == 0 then
				return channel, meta, string.sub(rawBody, 9)
			elseif codec == 1 and #rawBody >= 12 then
				local uncompLen = buffer.readu32(b, 8)
				return channel, meta, lz4DecompressBlock(b, 12, uncompLen)
			end
		end
	end
	return CH_EXECUTE, 0, rawBody
end

local function pushFrame(channel: number, meta: number, payload: string)
	if not connected then
		return
	end
	local body = packCompactFrame(channel, meta, payload)
	pcall(function()
		HttpService:RequestAsync({
			Url = BASE_URL .. "/push",
			Method = "POST",
			Headers = { ["Content-Type"] = "application/octet-stream" },
			Body = body,
		})
	end)
end

local function pushConsole(levelMeta: number, text: string)
	pushFrame(CH_CONSOLE, levelMeta, text)
end

local function executeInStudio(targetMeta: number, code: string)
	local envName = if targetMeta == 1
		then "PlaytestClient"
		elseif targetMeta == 2 then "PlaytestServer"
		elseif targetMeta == 3 then "EditMode"
		else "Studio"

	-- Try direct plugin loadstring first, then fallback to Script/LocalScript in Playtest
	local okCompile, fnOrErr = pcall(loadstring, code, "=Beryllium_" .. envName)
	if okCompile and type(fnOrErr) == "function" then
		task.spawn(function()
			local okRun, runErr = pcall(fnOrErr)
			if okRun then
				pushFrame(CH_EXECUTE, targetMeta, "Executed cleanly in " .. envName)
			else
				pushConsole(2, "Runtime error (" .. envName .. "): " .. tostring(runErr))
			end
		end)
		return
	end

	-- Fallback for contexts where loadstring is disabled: create a transient Script/LocalScript
	if RunService:IsRunning() then
		if targetMeta == 1 and Players.LocalPlayer then
			local gui = Players.LocalPlayer:FindFirstChildOfClass("PlayerGui")
			if gui then
				local ls = Instance.new("LocalScript")
				ls.Name = "BerylliumExec_" .. tostring(math.random(1000, 9999))
				ls.Source = code
				ls.Parent = gui
				pushFrame(CH_EXECUTE, targetMeta, "Dispatched LocalScript in PlaytestClient")
				return
			end
		else
			local s = Instance.new("Script")
			s.Name = "BerylliumExec_" .. tostring(math.random(1000, 9999))
			s.Source = code
			s.Parent = ServerScriptService
			pushFrame(CH_EXECUTE, targetMeta, "Dispatched Script in ServerScriptService")
			return
		end
	end

	pushConsole(2, "Cannot compile script in " .. envName .. ": " .. tostring(fnOrErr))
end

local function pollLoop()
	while connected do
		local ok, res = pcall(function()
			return HttpService:RequestAsync({
				Url = BASE_URL .. "/poll",
				Method = "GET",
			})
		end)

		if ok and res.Success then
			if res.StatusCode == 200 and type(res.Body) == "string" and #res.Body > 0 then
				local ch, meta, payload = unpackFrame(res.Body)
				if ch == CH_EXECUTE then
					executeInStudio(meta, payload)
				elseif ch == CH_CONTROL and #payload >= 1 and string.byte(payload, 1) == 3 then
					pushFrame(CH_CONTROL, meta, "\x04") -- PONG
				end
			end
		else
			task.wait(0.35)
		end
		task.wait(0.02)
	end
end

local function disconnectBridge()
	connected = false
	toggleBtn:SetActive(false)
	if logConn then
		logConn:Disconnect()
		logConn = nil
	end
end

local function connectBridge()
	local okHealth, healthRes = pcall(function()
		return HttpService:RequestAsync({
			Url = BASE_URL .. "/health",
			Method = "GET",
		})
	end)

	if not (okHealth and healthRes.Success) then
		warn("[Beryllium] Could not reach " .. BASE_URL .. " (open `http://127.0.0.1:7780` in Beryllium's Bridge tab and enable HttpService).")
		toggleBtn:SetActive(false)
		return
	end

	connected = true
	toggleBtn:SetActive(true)

	-- Forward Studio print / warn / error logs to Beryllium terminal
	logConn = LogService.MessageOut:Connect(function(message: string, messageType: Enum.MessageType)
		if string.sub(message, 1, 11) == "[Beryllium]" then
			return
		end
		local meta = if messageType == Enum.MessageType.MessageWarning
			then 1
			elseif messageType == Enum.MessageType.MessageError then 2
			else 0
		pushConsole(meta, message)
	end)

	-- Send BE_OP_HELLO (0x01)
	pushFrame(CH_CONTROL, 0, "\x01")
	pushConsole(0, "Studio plugin connected (" .. (if RunService:IsEdit() then "Edit" else "Playtest") .. ").")

	task.spawn(pollLoop)
end

toggleBtn.Click:Connect(function()
	if connected then
		disconnectBridge()
	else
		connectBridge()
	end
end)

plugin.Unloading:Connect(disconnectBridge)