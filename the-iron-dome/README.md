# THE IRON DOME

## Installation
For this assignment I used Oracle Virtual box and installed two Ubuntu 22.04.05 LTS VMs

## Setup of VMs
Used ubuntu-22.04.5-desktop-amd64.iso to create VMs with the following configurations

### VM1 (server)

- Name  - ubuntu 
- RAM   - 4Gb
- Space - 25GB
- CPUs - 2

### VM2 (client)

- Name  - ubuntu1
- RAM   - 3Gb
- Space - 25GB
- CPUs - 1

Connected VM1 and VM2 with bridged adapter

## OpenVPN Configuration

On Server Side:
- `ca.crt`
- `dh.pem`
- `server.crt`
- `server.key`

On Client Side:
- `ca.crt`
- `client1.crt`
- `client1.key`
- `client.conf`

Sent the openvpn traffic through the default openvpn port i.e, 1194. We can send traffic through other port by changing the port numbers in the client and server configuration files. Make sure that IP in client.conf matches with the IP of server machine.

To start
On Server:
- `sudo systemctl start openvpn@server`

On Client:
- `sudo openvpn --config ~/path_to_the_client.conf_file`

Check `ip a` on both the machines they should have `tun0` interface
## Wireguard Configuration

On Server Side:
- `wg0.conf`

On Client Side:
- `wg0.conf`

In the client side wg0 I used server's public key, client's private key and server's IP. Where as on the server side wg0 I used server's private key and client public key. 

check `ip a` on the devices they should have `wg0` interface..

## Plugin Usage

For OpenVPN or wireguard, since they can run over any port. I used a heuristic dissector to inspect the packet bytes and returns true if the packet matches the protocol structure. Used heuristic dissector so that openvpn packets will be identified irrespective of the port number on which it is working. [Ref](https://mika-s.github.io/wireshark/lua/dissector/2018/12/30/creating-port-independent-wireshark-dissectors-in-lua.html) 

Place plugins in `~/.config/wireshark/plugins` and open the wireshark, if no error on opening then plugins are working else need to debug..
