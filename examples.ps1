$ServerIp = "YOUR_PUBLIC_SERVER_IP"
$Secret = "CHANGE_ME"
$DeviceId = "dev-box-01"

# Start the public relay server.
python .\windows_ssh.py server --control-port 9000

# Start the internal Windows agent.
python .\windows_ssh.py agent `
  --server-host $ServerIp `
  --server-port 9000 `
  --device-id $DeviceId `
  --secret $Secret `
  --target-host 127.0.0.1 `
  --target-port 22 `
  --ensure-sshd

# Open a temporary SSH entry on the public server.
python .\windows_ssh.py open `
  --server-host $ServerIp `
  --server-port 9000 `
  --device-id $DeviceId `
  --secret $Secret `
  --bind-port 22022 `
  --ttl-seconds 1800

# Connect from the outside.
ssh YOUR_WINDOWS_USER@$ServerIp -p 22022

# Close the temporary entry when done.
python .\windows_ssh.py close `
  --server-host $ServerIp `
  --server-port 9000 `
  --device-id $DeviceId `
  --secret $Secret `
  --bind-port 22022

# If you want to fully close the local SSH exposure on the client:
python .\windows_ssh.py sshd-off
