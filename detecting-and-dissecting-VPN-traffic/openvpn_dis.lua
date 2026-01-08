-- OPENVPN DISSECTOR FOR Assignment 2 PETS
-- 22b0913 Umesh 

-- Define new protocol
local openvpn_proto = Proto("openvpn_poc", "OpenVPN (POC)")
-- Using WireShark's Lua API Proto to define new protocol type 

-- Fields we are interested in:
--   - RAW 1 Byte OPCODE
--   - Decoded opcode value
--   - Key-id
--   - Peer-id (4 bytes after opcode)
--   - Message name
--   - Data (rest of payload)

local ovpn_opcode_raw = ProtoField.uint8("openvpn_poc.opcode_raw", "OpCode (raw)", base.HEX)
local ovpn_opcode     = ProtoField.uint8("openvpn_poc.opcode", "Opcode", base.DEC)
local ovpn_key_id     = ProtoField.uint8("openvpn_poc.key_id", "Key ID", base.DEC)
local ovpn_peer_id    = ProtoField.uint32("openvpn_poc.peer_id", "Peer ID", base.DEC)
local ovpn_msg_name   = ProtoField.string("openvpn_poc.msg", "MESSAGE TYPE")
local ovpn_data       = ProtoField.bytes("openvpn_poc.data", "Data")

-- Fields
openvpn_proto.fields = { 
    ovpn_opcode_raw, ovpn_opcode, ovpn_key_id, ovpn_peer_id, ovpn_msg_name, ovpn_data 
}

-- Opcode -> name map
local map_opcodes = {
    [1]  = "OVPN_CONTROL_HARD_RESET_CLIENT_V1",
    [2]  = "OVPN_CONTROL_HARD_RESET_SERVER_V1",
    [3]  = "OVPN_CONTROL_SOFT_RESET_V1",
    [4]  = "OVPN_CONTROL_V1",
    [5]  = "OVPN_ACK_V1",
    [6]  = "OVPN_DATA_V1",
    [7]  = "OVPN_CONTROL_HARD_RESET_CLIENT_V2", 
    [8]  = "OVPN_CONTROL_HARD_RESET_SERVER_V2",
    [9]  = "OVPN_DATA_V2",
    [10] = "OVPN_CONTROL_HARD_RESET_CLIENT_V3",
    [11] = "OVPN_CONTROL_WKC_V1",
}

-- Helper: convert opcode to name
local function get_opcode_name(op)
    if map_opcodes[op] ~= nil then
        return map_opcodes[op] 
    else
        return "Unknown Opcode - " .. tostring(op)
    end
end

-- Check for UDP
local function check_udp(buffer, pinfo, tree)
    local len = buffer:len()
    if len < 1 then return false end

    local b0     = buffer(0, 1):uint()
    local opcode = math.floor(b0 / 8) -- opcode = top 5 bits

    if opcode >= 1 and opcode <= 11 then
        openvpn_proto.dissector(buffer, pinfo, tree)
        return true
    end
    return false
end

-- check for TCP
local function check_tcp(buffer, pinfo, tree)
    local len = buffer:len()
    if len < 3 then return false end

    local pktlen = buffer(0, 2):uint()
    if pktlen == 0 then return false end

    local b1     = buffer(2, 1):uint()
    local opcode = math.floor(b1 / 8)

    if opcode >= 1 and opcode <= 11 then
        openvpn_proto.dissector(buffer, pinfo, tree)
        return true
    end
    return false
end

-- Real dissector
function openvpn_proto.dissector(buffer, pinfo, tree)
    local length = buffer:len()
    if length == 0 then return end

    pinfo.cols.protocol = openvpn_proto.name
    local offset = 0

    -- TCP
    if length >= 3 then
        local temp_length = buffer(0, 2):uint()
        if temp_length > 0 and temp_length <= (length - 2) then
            offset = 2 -- Skip TCP length prefix
        end
    end
    local opcode_raw = buffer(offset, 1):uint()
    local opcode     = math.floor(opcode_raw / 8)
    local key_id     = opcode_raw % 8
    local msgname    = get_opcode_name(opcode)
    local peer_id
    if (length - offset) >= 5 then
        peer_id = buffer(offset + 1, 4):uint()
    end
    local data_offset = offset + 5
    local data_field
    if data_offset < length then
        data_field = buffer(data_offset, length - data_offset)
    end

    -- tree
    local subtree = tree:add(openvpn_proto, buffer(), "OpenVPN POC DATA")
    subtree:add(ovpn_opcode_raw, buffer(offset, 1))
    subtree:add(ovpn_opcode, opcode)
    subtree:add(ovpn_key_id, key_id)
    if peer_id ~= nil then
        subtree:add(ovpn_peer_id, peer_id)
    end
    subtree:add(ovpn_msg_name, msgname)
    if data_field ~= nil then
        subtree:add(ovpn_data, data_field)
    end
    pinfo.cols.info = "OPENVPN MSG: "..msgname
end

openvpn_proto:register_heuristic("udp", check_udp)
openvpn_proto:register_heuristic("tcp", check_tcp)
