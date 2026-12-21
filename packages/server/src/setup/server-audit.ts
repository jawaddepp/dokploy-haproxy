import { Client } from "ssh2";
import { findServerById } from "../services/server";
import { sshKeepalive } from "../utils/process/execAsync";

// Thanks for the idea to https://github.com/healthyhost/audit-vps-script/tree/main
const validateUfw = () => `
  if command -v ufw >/dev/null 2>&1; then
    isInstalled=true
    isActive=$($SUDO_CMD ufw status 2>/dev/null | grep -q "Status: active" && echo true || echo false)
    defaultIncoming=$($SUDO_CMD ufw status verbose 2>/dev/null | grep "Default:" | grep "incoming" | awk '{print $2}' | head -n1 | tr -d '\\r')
    echo "{\\"installed\\": $isInstalled, \\"active\\": $isActive, \\"defaultIncoming\\": \\"$defaultIncoming\\"}"
  else
    echo "{\\"installed\\": false, \\"active\\": false, \\"defaultIncoming\\": \\"unknown\\"}"
  fi
`;

const validateSsh = () => `
  if (command -v systemctl >/dev/null 2>&1 && (systemctl is-active --quiet sshd || systemctl is-active --quiet ssh)) || pgrep -x sshd >/dev/null 2>&1; then
    isEnabled=true
    
    # Get the sshd config file path
    sshd_config=$($SUDO_CMD sshd -T 2>/dev/null | grep -i "^configfile" | awk '{print $2}')
    
    # If we couldn't get the path, use the default
    if [ -z "$sshd_config" ]; then
      sshd_config="/etc/ssh/sshd_config"
    fi
    
    # Check for key authentication
    # SSH key auth is enabled by default unless explicitly disabled
    pubkey_line=$($SUDO_CMD grep -i "^PubkeyAuthentication" "$sshd_config" 2>/dev/null | grep -v "#" | head -n1)
    if [ -z "$pubkey_line" ] || echo "$pubkey_line" | grep -q -i "yes"; then
      keyAuth=true
    else
      keyAuth=false
    fi
    
    # Get the exact PermitRootLogin value from config
    # This preserves values like "prohibit-password" without normalization
    permitRootLogin=$($SUDO_CMD grep -i "^PermitRootLogin" "$sshd_config" 2>/dev/null | grep -v "#" | awk '{print $2}' | head -n1 | tr -d '\\r')
    if [ -z "$permitRootLogin" ]; then
      # Default is prohibit-password in newer versions
      permitRootLogin="prohibit-password"
    fi
    
    # Get the exact PasswordAuthentication value from config
    passwordAuth=$($SUDO_CMD grep -i "^PasswordAuthentication" "$sshd_config" 2>/dev/null | grep -v "#" | awk '{print $2}' | head -n1 | tr -d '\\r')
    if [ -z "$passwordAuth" ]; then
      # Default is yes
      passwordAuth="yes"
    fi
    
    # Get the exact UsePAM value from config
    usePam=$($SUDO_CMD grep -i "^UsePAM" "$sshd_config" 2>/dev/null | grep -v "#" | awk '{print $2}' | head -n1 | tr -d '\\r')
    if [ -z "$usePam" ]; then
      # Default is yes in most distros
      usePam="yes"
    fi
    
    # Return the results with exact values from config file
    echo "{\\"enabled\\": $isEnabled, \\"keyAuth\\": $keyAuth, \\"permitRootLogin\\": \\"$permitRootLogin\\", \\"passwordAuth\\": \\"$passwordAuth\\", \\"usePam\\": \\"$usePam\\"}"
  else
    echo "{\\"enabled\\": false, \\"keyAuth\\": false, \\"permitRootLogin\\": \\"unknown\\", \\"passwordAuth\\": \\"unknown\\", \\"usePam\\": \\"unknown\\"}"
  fi
`;

const validateFail2ban = () => `
  if command -v fail2ban-client >/dev/null 2>&1; then
    isInstalled=true
    if command -v systemctl >/dev/null 2>&1; then
      isEnabled=$(systemctl is-enabled --quiet fail2ban.service 2>/dev/null && echo true || echo false)
      isActive=$(systemctl is-active --quiet fail2ban.service 2>/dev/null && echo true || echo false)
    else
      isEnabled=false
      isActive=$(pgrep -x fail2ban-server >/dev/null 2>&1 && echo true || echo false)
    fi
    
    if [ -f "/etc/fail2ban/jail.local" ]; then
      sshEnabled=$(grep -A10 "^\\[sshd\\]" /etc/fail2ban/jail.local | grep "enabled" | awk '{print $NF}' | tr -d '[:space:]')
      sshMode=$(grep -A10 "^\\[sshd\\]" /etc/fail2ban/jail.local | grep "^mode[[:space:]]*=[[:space:]]*aggressive" >/dev/null && echo "aggressive" || echo "normal")
      echo "{\\"installed\\": $isInstalled, \\"enabled\\": $isEnabled, \\"active\\": $isActive, \\"sshEnabled\\": \\"$sshEnabled\\", \\"sshMode\\": \\"$sshMode\\"}"
    else
      echo "{\\"installed\\": $isInstalled, \\"enabled\\": $isEnabled, \\"active\\": $isActive, \\"sshEnabled\\": \\"false\\", \\"sshMode\\": \\"normal\\"}"
    fi
  else
    echo "{\\"installed\\": false, \\"enabled\\": false, \\"active\\": false, \\"sshEnabled\\": \\"false\\", \\"sshMode\\": \\"normal\\"}"
  fi
`;

export const serverAudit = async (serverId: string) => {
	const client = new Client();
	const server = await findServerById(serverId);
	if (!server.sshKeyId) {
		throw new Error("No SSH Key found");
	}

	return new Promise<any>((resolve, reject) => {
		let settled = false;
		const finish = (fn: () => void) => {
			if (settled) return;
			settled = true;
			fn();
		};
		client
			.once("ready", () => {
				const bashCommand = `
          if [ "$(id -u)" -eq 0 ]; then
            SUDO_CMD=""
          elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
            SUDO_CMD="sudo"
          else
            SUDO_CMD=""
          fi

          command_exists() {
            command -v "$@" > /dev/null 2>&1
          }

          ufwStatus=$(${validateUfw()})
          sshStatus=$(${validateSsh()})
          fail2banStatus=$(${validateFail2ban()})

          echo "{\\"ufw\\": $ufwStatus, \\"ssh\\": $sshStatus, \\"fail2ban\\": $fail2banStatus}"
        `;

				client.exec(bashCommand, (err, stream) => {
					if (err) {
						client.end();
						finish(() => reject(err));
						return;
					}
					let output = "";
					stream
						.on("close", () => {
							client.end();
							try {
								const result = JSON.parse(output.trim());
								finish(() => resolve(result));
							} catch (parseError) {
								finish(() =>
									reject(
										new Error(
											`Failed to parse output: ${parseError instanceof Error ? parseError.message : parseError}`,
										),
									),
								);
							}
						})
						.on("data", (data: string) => {
							output += data;
						})
						.stderr.on("data", (_data) => {});
				});
			})
			.on("error", (err) => {
				client.end();
				if (err.level === "client-authentication") {
					finish(() =>
						reject(
							new Error(
								`Authentication failed: Invalid SSH private key. ❌ Error: ${err.message} ${err.level}`,
							),
						),
					);
				} else {
					finish(() => reject(new Error(`SSH connection error: ${err.message}`)));
				}
			})
			.on("close", () => {
				finish(() =>
					reject(
						new Error("SSH connection closed before server audit completed"),
					),
				);
			})
			.connect({
				host: server.ipAddress,
				port: server.port,
				username: server.username,
				privateKey: server.sshKey?.privateKey,
				readyTimeout: 30_000,
				...sshKeepalive,
			});
	});
};
