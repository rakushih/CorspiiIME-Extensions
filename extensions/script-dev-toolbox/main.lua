-- @hint /calc 实时数学表达式计算（如 /calc (12+8)*3）
-- @hint /uuid 生成随机 UUID v4
-- @hint /date 当前日期、时间与 Unix 时间戳
-- @hint /case 变量命名格式互转（camel / snake / Pascal）
-- @hint /hex 十进制与十六/二进制互转
-- @hint /b64 Base64 编码与解码

local WEEKDAYS = { "星期日", "星期一", "星期二", "星期三", "星期四", "星期五", "星期六" }

-- 递归下降安全四则与乘方求值器（无需 load()，100% 沙箱安全）
local function eval_expr(src)
  local pos = 1
  local len = #src
  local function skip()
    while pos <= len and src:sub(pos, pos):match("%s") do pos = pos + 1 end
  end
  local parse_add
  local function parse_primary()
    skip()
    if pos > len then return nil end
    local ch = src:sub(pos, pos)
    if ch == "(" then
      pos = pos + 1
      local v = parse_add()
      skip()
      if not v or src:sub(pos, pos) ~= ")" then return nil end
      pos = pos + 1
      return v
    elseif ch == "+" then
      pos = pos + 1
      return parse_primary()
    elseif ch == "-" then
      pos = pos + 1
      local v = parse_primary()
      return v and -v or nil
    end
    local num = src:match("^%d+%.?%d*", pos)
    if not num or #num == 0 then return nil end
    pos = pos + #num
    return tonumber(num)
  end
  local function parse_pow()
    local left = parse_primary()
    if not left then return nil end
    skip()
    if src:sub(pos, pos) == "^" then
      pos = pos + 1
      local right = parse_pow()
      if not right then return nil end
      return left ^ right
    end
    return left
  end
  local function parse_mul()
    local left = parse_pow()
    if not left then return nil end
    while true do
      skip()
      local ch = src:sub(pos, pos)
      if ch == "*" or ch == "/" or ch == "%" then
        pos = pos + 1
        local right = parse_pow()
        if not right then return nil end
        if ch == "*" then left = left * right
        elseif ch == "/" then
          if right == 0 then return nil end
          left = left / right
        else
          if right == 0 then return nil end
          left = left % right
        end
      else
        break
      end
    end
    return left
  end
  parse_add = function()
    local left = parse_mul()
    if not left then return nil end
    while true do
      skip()
      local ch = src:sub(pos, pos)
      if ch == "+" or ch == "-" then
        pos = pos + 1
        local right = parse_mul()
        if not right then return nil end
        left = (ch == "+") and (left + right) or (left - right)
      else
        break
      end
    end
    return left
  end
  local v = parse_add()
  skip()
  if not v or pos <= len or v ~= v or v == math.huge or v == -math.huge then return nil end
  return v
end

local function fmt_num(v)
  if math.abs(v - math.floor(v + 0.5)) < 1e-10 and math.abs(v) < 1e15 then
    return string.format("%.0f", v)
  end
  return (string.format("%.8f", v):gsub("0+$", ""):gsub("%.$", ""))
end

local function to_bin(n)
  if n == 0 then return "0b0" end
  local bits = {}
  local x = math.floor(n)
  while x > 0 and #bits < 64 do
    bits[#bits + 1] = tostring(x % 2)
    x = math.floor(x / 2)
  end
  local out = {}
  for i = #bits, 1, -1 do out[#out + 1] = bits[i] end
  return "0b" .. table.concat(out)
end

local function split_words(s)
  local spaced = s:gsub("([a-z0-9])([A-Z])", "%1 %2"):gsub("[_%-%./]+", " ")
  local words = {}
  for w in spaced:gmatch("%S+") do
    words[#words + 1] = w:lower()
  end
  return words
end

function on_command(cmd, arg, ctx)
  if cmd == "/uuid" then
    local u = corspii.uuid()
    return {
      { text = u, comment = "UUID v4" },
      { text = u:upper(), comment = "大写 UUID" },
      { text = u:gsub("-", ""), comment = "无连字符" },
    }
  elseif cmd == "/date" then
    local t = corspii.time()
    local cn = string.format("%d年%02d月%02d日", t.year, t.month, t.day)
    local wd = WEEKDAYS[(t.wday or 0) + 1] or ""
    return {
      { text = t.date, comment = wd },
      { text = cn, comment = "中文日期" },
      { text = t.date .. " " .. t.clock, comment = "日期时间" },
      { text = t.iso, comment = "ISO-8601" },
      { text = tostring(t.timestamp), comment = "Unix 秒" },
    }
  elseif cmd == "/calc" then
    if #arg == 0 then
      return { { text = "/calc ", comment = "输入算式如 (12+8)*3", fill = true } }
    end
    local v = eval_expr(arg)
    if v then
      local s = fmt_num(v)
      return {
        { text = s, comment = "计算结果" },
        { text = arg .. " = " .. s, comment = "完整等式" },
      }
    end
    return { { text = arg, comment = "继续输入有效算式" } }
  elseif cmd == "/case" then
    if #arg == 0 then
      return { { text = "/case ", comment = "输入词组如 hello_world", fill = true } }
    end
    local ws = split_words(arg)
    if #ws == 0 then return {} end
    local snake = table.concat(ws, "_")
    local kebab = table.concat(ws, "-")
    local upper = snake:upper()
    local pascal_t, camel_t = {}, {}
    for i, w in ipairs(ws) do
      local cap = w:sub(1, 1):upper() .. w:sub(2)
      pascal_t[i] = cap
      camel_t[i] = (i == 1) and w or cap
    end
    return {
      { text = table.concat(camel_t), comment = "camelCase" },
      { text = snake, comment = "snake_case" },
      { text = table.concat(pascal_t), comment = "PascalCase" },
      { text = kebab, comment = "kebab-case" },
      { text = upper, comment = "UPPER_CASE" },
    }
  elseif cmd == "/hex" then
    if #arg == 0 then
      return { { text = "/hex ", comment = "输入数字如 255 或 0xff", fill = true } }
    end
    local n = tonumber(arg)
    if not n and arg:match("^0[xX][0-9a-fA-F]+$") then n = tonumber(arg:sub(3), 16) end
    if n and n >= 0 and n < 2^52 then
      local iv = math.floor(n)
      return {
        { text = string.format("0x%X", iv), comment = "十六进制" },
        { text = tostring(iv), comment = "十进制" },
        { text = to_bin(iv), comment = "二进制" },
      }
    end
    return { { text = arg, comment = "请输入非负整数或 0x 十六进制" } }
  elseif cmd == "/b64" then
    if #arg == 0 then
      return { { text = "/b64 ", comment = "输入文本进行 Base64 编解码", fill = true } }
    end
    local enc = corspii.base64_encode(arg)
    local out = { { text = enc, comment = "Base64 编码" } }
    if #arg >= 4 and arg:match("^[A-Za-z0-9+/=]+$") then
      local dec = corspii.base64_decode(arg)
      if #dec > 0 then
        out[#out + 1] = { text = dec, comment = "Base64 解码" }
      end
    end
    return out
  end
  return {}
end
