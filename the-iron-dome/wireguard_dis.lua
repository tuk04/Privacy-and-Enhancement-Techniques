-- WireGuard Dissector for the PETS ASSIGNMENT 2
-- WireGuard protocol
local wg_proto = Proto("wireguard_poc", "WireGuard (POC)")

-- Common fields
local f_type     = ProtoField.uint8("wireguard_poc.type", "Message Type", base.DEC)
local f_msg_name = ProtoField.string("wireguard_poc.msg_name", "Message Name")
local f_reserved = ProtoField.bytes("wireguard_poc.reserved", "Reserved")
local f_payload  = ProtoField.bytes("wireguard_poc.payload", "Encrypted Payload")
local f_sender   = ProtoField.uint32("wireguard_poc.sender_index", "Sender Index", base.HEX) -- HEX since in normal wg hex is there
local f_receiver = ProtoField.uint32("wireguard_poc.receiver_index", "Receiver Index", base.HEX)
local f_counter  = ProtoField.uint64("wireguard_poc.counter", "Counter", base.DEC) -- decimal

wg_proto.fields = { f_type, f_msg_name, f_reserved, f_sender, f_receiver, f_counter, f_payload }

-- 
local msg_map = {
    [1] = "WgPOC HANDSHAKE_INIT",
    [2] = "WgPOC HANDSHAKE_RESPONSE",
    [3] = "WgPOC HANDSHAKE_COOKIE",
    [4] = "WgPOC DATA"
}

local function get_msg_name(t) return msg_map[t] or ("Unknown - "..t) end

-- UDP check function
local function check_udp(buffer, pinfo, tree)
    if buffer:len() < 1 then return false end
    local t = buffer(0,1):uint()
    if msg_map[t] then
        wg_proto.dissector(buffer,pinfo,tree)
        return true
    end
    return false
end

-- Real Dissector
function wg_proto.dissector(buffer,pinfo,tree)
    local len = buffer:len()
    if len == 0 then return end
    pinfo.cols.protocol = wg_proto.name

    local msg_type = buffer(0,1):uint()
    local msg_name = get_msg_name(msg_type)
    local subtree = tree:add(wg_proto, buffer(), "WireGuard POC DATA")
    subtree:add(f_type, buffer(0,1))
    subtree:add(f_msg_name, msg_name)

	if msg_type == 1 then -- HANDSHAKE_INIT
	    subtree:add(f_reserved, buffer(1,3))
	    subtree:add(f_sender, buffer(4,4):le_uint())
	    subtree:add(f_payload, buffer(8,len-8))  
	elseif msg_type == 2 then -- HANDSHAKE_RESPONSE
	    subtree:add(f_reserved, buffer(1,3))
	    subtree:add(f_receiver, buffer(4,4):le_uint())
	    subtree:add(f_payload, buffer(8,len-8))
	elseif msg_type == 4 then -- DATA
	    subtree:add(f_reserved, buffer(1,3))
	    subtree:add(f_receiver, buffer(4,4):le_uint())
	    subtree:add(f_counter, buffer(8,8):le_uint64()) -- decimal
	    subtree:add(f_payload, buffer(16,len-16))
	end

    pinfo.cols.info = "WireGuard POC MSG: "..msg_name
end

wg_proto:register_heuristic("udp", check_udp)

