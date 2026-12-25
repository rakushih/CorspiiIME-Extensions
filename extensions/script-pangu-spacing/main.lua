-- CorspiiIME 官方脚本扩展：盘古之白（中英文/数字间自动加空格）
-- 运行于纯本地 Lua 5.4.7 沙箱，无任何文件与联网权限。

local function is_cjk(cp)
  return (cp >= 0x4E00 and cp <= 0x9FFF)
      or (cp >= 0x3400 and cp <= 0x4DBF)
      or (cp >= 0xF900 and cp <= 0xFAFF)
end

local function is_alnum(cp)
  return (cp >= 0x30 and cp <= 0x39)
      or (cp >= 0x41 and cp <= 0x5A)
      or (cp >= 0x61 and cp <= 0x7A)
end

local function last_codepoint(s)
  if not s or #s == 0 then return nil end
  local last = nil
  for _, cp in utf8.codes(s) do last = cp end
  return last
end

local function first_codepoint(s)
  if not s or #s == 0 then return nil end
  for _, cp in utf8.codes(s) do return cp end
  return nil
end

function on_commit(text, ctx)
  if not text or #text == 0 then return text end
  local out = {}
  local prev_cp = nil
  for _, cp in utf8.codes(text) do
    if prev_cp then
      if (is_cjk(prev_cp) and is_alnum(cp)) or (is_alnum(prev_cp) and is_cjk(cp)) then
        out[#out + 1] = " "
      end
    end
    out[#out + 1] = utf8.char(cp)
    prev_cp = cp
  end
  local result = table.concat(out)
  -- 跨词衔接：如果上一次刚上屏的尾字与本次首字恰好是中英/数字交界，自动在开头补一个空格
  local prev = ctx and ctx.prev or ""
  local p_last = last_codepoint(prev)
  local c_first = first_codepoint(result)
  if p_last and c_first then
    if (is_cjk(p_last) and is_alnum(c_first)) or (is_alnum(p_last) and is_cjk(c_first)) then
      result = " " .. result
    end
  end
  return result
end
