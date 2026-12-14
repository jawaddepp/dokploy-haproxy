import { Client } from "ssh2";
import { findServerById } from "../services/server";
import { sshKeepalive } from "../utils/process/execAsync";

export const validateDocker = () => `
  if command_exists docker; then
     echo "$(docker --version | awk '{print $3}' | sed 's/,//') true"
  else
    echo "0.0.0 false"
  fi
`;

export const validateRClone = () => `
  if command_exists rclone; then
    echo "$(rclone --version | head -n 1 | awk '{print $2}' | sed 's/^v//') true"
  else
    echo "0.0.0 false"
  fi
`;

export const validateSwarm = () => `
  if docker info --format '{{.Swarm.LocalNodeState}}' | grep -q 'active'; then
    echo true
  else
    echo false
  fi
`;

export const validateNixpacks = () => `
  if command_exists nixpacks; then
	version=$(nixpacks --version | awk '{print $2}')
    if [ -n "$version" ]; then
      echo "$version true"
    else
      echo "0.0.0 false"
    fi
  else
    echo "0.0.0 false"
  fi
`;

export const validateRailpack = () => `
  if command_exists railpack; then
    version=$(railpack --version | awk '{print $3}')
    if [ -n "$version" ]; then
      echo "$version true"
    else
      echo "0.0.0 false"
    fi
  else
    echo "0.0.0 false"
  fi
`;
export const validateBuildpacks = () => `
  if command_exists pack; then
    version=$(pack --version | awk '{print $1}')
    if [ -n "$version" ]; then
      echo "$version true"
    else
      echo "0.0.0 false"
    fi
  else
    echo "0.0.0 false"
  fi
`;

export const validateTraefik = () => `
  image=""
  running="false"
  for name in dokploy-haproxy dokploy-traefik; do
    if docker service inspect "$name" >/dev/null 2>&1; then
      image=$(docker service inspect "$name" --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' 2>/dev/null)
      if [ -n "$(docker service ps "$name" --filter desired-state=running --format '{{.CurrentState}}' 2>/dev/null | grep -i '^Running')" ]; then
        running="true"
      fi
      break
    elif docker container inspect "$name" >/dev/null 2>&1; then
      image=$(docker container inspect "$name" --format '{{.Config.Image}}' 2>/dev/null)
      if [ "$(docker container inspect "$name" --format '{{.State.Running}}' 2>/dev/null)" = "true" ]; then
        running="true"
      fi
      break
    fi
  done
  if [ -n "$image" ] && [ "$running" = "true" ]; then
    ref=$(echo "$image" | sed 's/@.*//')
    last_seg="\${ref##*/}"
    case "$last_seg" in
      *:*) ver=$(echo "\${last_seg#*:}" | sed 's/^v//') ;;
      *) ver="latest" ;;
    esac
    echo "$ver true"
  else
    echo "0.0.0 false"
  fi
`;

export const validateMainDirectory = () => `
  if [ -d "/etc/dokploy" ]; then
	echo true
  else
	echo false
  fi
`;

export const validateDokployNetwork = () => `
  if docker network ls | grep -q 'dokploy-network'; then
	echo true
  else
	echo false
  fi
`;

export const validateSudoAccess = () => `
  if [ "$(id -u)" -eq 0 ]; then
    echo "root true"
  elif sudo -n true 2>/dev/null; then
    echo "sudo true"
  else
    echo "none false"
  fi
`;

export const validateDockerGroup = () => `
  if groups | grep -qw docker; then
    echo true
  else
    echo false
  fi
`;

export const serverValidate = async (serverId: string) => {
	const client = new Client();
	const server = await findServerById(serverId);
	if (!server.sshKeyId) {
		throw new Error("No SSH Key found");
	}

	return new Promise<string>((resolve, reject) => {
		let settled = false;
		const finish = (fn: () => void) => {
			if (settled) return;
			settled = true;
			fn();
		};
		client
			.once("ready", () => {
				const bashCommand = `
          command_exists() {
            command -v "$@" > /dev/null 2>&1
          }

          dockerVersionEnabled=$(${validateDocker()})
          rcloneVersionEnabled=$(${validateRClone()})
          nixpacksVersionEnabled=$(${validateNixpacks()})
          buildpacksVersionEnabled=$(${validateBuildpacks()})
          railpackVersionEnabled=$(${validateRailpack()})
          traefikVersionEnabled=$(${validateTraefik()})
          dockerVersion=$(echo $dockerVersionEnabled | awk '{print $1}')
          dockerEnabled=$(echo $dockerVersionEnabled | awk '{print $2}')

          rcloneVersion=$(echo $rcloneVersionEnabled | awk '{print $1}')
          rcloneEnabled=$(echo $rcloneVersionEnabled | awk '{print $2}')

          nixpacksVersion=$(echo $nixpacksVersionEnabled | awk '{print $1}')
          nixpacksEnabled=$(echo $nixpacksVersionEnabled | awk '{print $2}')

          railpackVersion=$(echo $railpackVersionEnabled | awk '{print $1}')
          railpackEnabled=$(echo $railpackVersionEnabled | awk '{print $2}')

          buildpacksVersion=$(echo $buildpacksVersionEnabled | awk '{print $1}')
          buildpacksEnabled=$(echo $buildpacksVersionEnabled | awk '{print $2}')

          traefikVersion=$(echo $traefikVersionEnabled | awk '{print $1}')
          traefikEnabled=$(echo $traefikVersionEnabled | awk '{print $2}')

          isDokployNetworkInstalled=$(${validateDokployNetwork()})
          isSwarmInstalled=$(${validateSwarm()})
          isMainDirectoryInstalled=$(${validateMainDirectory()})

          sudoAccessResult=$(${validateSudoAccess()})
          privilegeMode=$(echo $sudoAccessResult | awk '{print $1}')
          isDockerGroupMember=$(${validateDockerGroup()})

  echo "{\\"docker\\": {\\"version\\": \\"$dockerVersion\\", \\"enabled\\": $dockerEnabled}, \\"rclone\\": {\\"version\\": \\"$rcloneVersion\\", \\"enabled\\": $rcloneEnabled}, \\"nixpacks\\": {\\"version\\": \\"$nixpacksVersion\\", \\"enabled\\": $nixpacksEnabled}, \\"buildpacks\\": {\\"version\\": \\"$buildpacksVersion\\", \\"enabled\\": $buildpacksEnabled}, \\"railpack\\": {\\"version\\": \\"$railpackVersion\\", \\"enabled\\": $railpackEnabled}, \\"traefik\\": {\\"version\\": \\"$traefikVersion\\", \\"enabled\\": $traefikEnabled}, \\"isDokployNetworkInstalled\\": $isDokployNetworkInstalled, \\"isSwarmInstalled\\": $isSwarmInstalled, \\"isMainDirectoryInstalled\\": $isMainDirectoryInstalled, \\"privilegeMode\\": \\"$privilegeMode\\", \\"dockerGroupMember\\": $isDockerGroupMember}"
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
					finish(() =>
						reject(new Error(`SSH connection error: ${err.message}`)),
					);
				}
			})
			.on("close", () => {
				finish(() =>
					reject(
						new Error("SSH connection closed before validation completed"),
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
