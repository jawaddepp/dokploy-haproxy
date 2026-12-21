import { createWriteStream } from "node:fs";
import path from "node:path";
import { IS_CLOUD, paths } from "@dokploy/server/constants";
import { getDokployUrl } from "@dokploy/server/services/admin";
import {
	createServerDeployment,
	updateDeploymentStatus,
} from "@dokploy/server/services/deployment";
import {
	findServerById,
	updateServerById,
} from "@dokploy/server/services/server";
import {
	getDefaultMiddlewares,
	getDefaultServerTraefikConfig,
	getProxyImageName,
	HAPROXY_CONTAINER_NAME,
	HAPROXY_CONTAINER_SYSCTLS,
	HAPROXY_NOFILE,
	HAPROXY_VERSION,
	LEGACY_TRAEFIK_CONTAINER_NAME,
	PROXY_CONTAINER_NAME,
	PROXY_ENGINE,
	TRAEFIK_HTTP3_PORT,
	TRAEFIK_PORT,
	TRAEFIK_SSL_PORT,
	TRAEFIK_VERSION,
} from "@dokploy/server/setup/traefik-setup";
import { quote } from "shell-quote";
import slug from "slugify";
import { Client } from "ssh2";
import { recreateDirectory } from "../utils/filesystem/directory";
import { sshKeepalive } from "../utils/process/execAsync";
import { setupMonitoring } from "./monitoring-setup";

const generateToken = () => {
	const array = new Uint8Array(64);
	crypto.getRandomValues(array);
	return Array.from(array, (byte) => byte.toString(16).padStart(2, "0")).join(
		"",
	);
};

export const slugify = (text: string | undefined) => {
	if (!text) {
		return "";
	}

	const cleanedText = text.trim().replace(/[^a-zA-Z0-9\s]/g, "");

	return slug(cleanedText, {
		lower: true,
		trim: true,
		strict: true,
	});
};

export const serverSetup = async (
	serverId: string,
	onLog?: (data: any) => void,
) => {
	const server = await findServerById(serverId);
	const { LOGS_PATH } = paths();

	const slugifyName = slugify(`server ${server.name}`);

	const fullPath = path.join(LOGS_PATH, slugifyName);

	await recreateDirectory(fullPath);

	const deployment = await createServerDeployment({
		serverId: server.serverId,
		title: "Setup Server",
		description: "Setup Server",
	});

	// Kept on disk too: a setup started by the connect command has no client
	// listening, and the onboarding screen reads its progress from here.
	const logFile = createWriteStream(deployment.logPath, { flags: "a" });
	logFile.on("error", () => {});
	const onData = (data: any) => {
		logFile.write(String(data));
		onLog?.(data);
	};

	try {
		const isBuildServer = server.serverType === "build";
		onData?.(
			isBuildServer
				? "\nInstalling Build Server Dependencies: ✅\n"
				: "\nInstalling Server Dependencies: ✅\n",
		);
		await installRequirements(serverId, onData);

		if (IS_CLOUD) {
			onData?.("\nConfiguring Monitoring: 🔄\n");

			const baseUrl = await getDokployUrl();
			const token = generateToken();
			const urlCallback = `${baseUrl}/api/trpc/notification.receiveNotification`;

			// Update server with monitoring configuration
			await updateServerById(serverId, {
				metricsConfig: {
					server: {
						...server.metricsConfig.server,
						token: token,
						urlCallback: urlCallback,
						cronJob: server.metricsConfig.server.cronJob || "0 0 * * *",
					},
					containers: server.metricsConfig.containers,
				},
			});

			await setupMonitoring(serverId);
			onData?.("\nMonitoring Configured: ✅\n");
		}

		await updateDeploymentStatus(deployment.deploymentId, "done");

		onData?.("\nSetup Server: ✅\n");
		return true;
	} catch (err) {
		console.log(err);

		await updateDeploymentStatus(deployment.deploymentId, "error");
		onData?.(`${err} ❌\n`);
		return false;
	} finally {
		logFile.end();
	}
};

export const reportDockerVersion = () => `
if command -v docker >/dev/null 2>&1; then
	INSTALLED_DOCKER_VERSION=$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)
	if [ -z "$INSTALLED_DOCKER_VERSION" ]; then
		INSTALLED_DOCKER_VERSION=$(docker --version 2>/dev/null | awk '{print $3}' | tr -d ',' || true)
	fi
	if [ -z "$INSTALLED_DOCKER_VERSION" ]; then
		INSTALLED_DOCKER_VERSION="unknown"
	fi
	DOCKER_VERSION_REPORT="$INSTALLED_DOCKER_VERSION (already installed)"
else
	DOCKER_VERSION_REPORT="$DOCKER_VERSION (will be installed)"
fi
`;

export const defaultCommand = (isBuildServer = false) => {
	const proxyLabel = PROXY_ENGINE === "haproxy" ? "HAProxy" : "Traefik";
	const bashCommand = `
set -e;
DOCKER_VERSION=28.5.0
OS_TYPE=$(grep -w "ID" /etc/os-release | cut -d "=" -f 2 | tr -d '"')
SYS_ARCH=$(uname -m)
CURRENT_USER=$USER

echo "Installing requirements for: OS: $OS_TYPE"

# Auto-detect sudo requirement (POSIX id -u works in sh/dash/ash as well as bash)
if [ "$(id -u)" -eq 0 ]; then
	SUDO_CMD=""
	echo "Running as root"
else
	if sudo -n true 2>/dev/null; then
		SUDO_CMD="sudo"
		echo "Running as $CURRENT_USER with sudo privileges"
	else
		echo "Error: Non-root user requires passwordless sudo access. ❌"
		echo "Configure with: echo '$CURRENT_USER ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/$CURRENT_USER"
		exit 1
	fi
fi

# Check if the OS is manjaro, if so, change it to arch
if [ "$OS_TYPE" = "manjaro" ] || [ "$OS_TYPE" = "manjaro-arm" ]; then
	OS_TYPE="arch"
fi

# Check if the OS is Asahi Linux, if so, change it to fedora
if [ "$OS_TYPE" = "fedora-asahi-remix" ]; then
	OS_TYPE="fedora"
fi

# Check if the OS is popOS, if so, change it to ubuntu
if [ "$OS_TYPE" = "pop" ]; then
	OS_TYPE="ubuntu"
fi

# Check if the OS is linuxmint, if so, change it to ubuntu
if [ "$OS_TYPE" = "linuxmint" ]; then
	OS_TYPE="ubuntu"
fi

#Check if the OS is zorin, if so, change it to ubuntu
if [ "$OS_TYPE" = "zorin" ]; then
	OS_TYPE="ubuntu"
fi

if [ "$OS_TYPE" = "arch" ] || [ "$OS_TYPE" = "archarm" ]; then
	OS_VERSION="rolling"
else
	OS_VERSION=$(grep -w "VERSION_ID" /etc/os-release | cut -d "=" -f 2 | tr -d '"')
fi

# Ubuntu 26.04 (resolute) ships a docker-ce repo that has no 28.5.0, so the
# default pin is absent from apt-cache madison and get.docker.com aborts before
# installing Docker. Repin to a version present on every architecture Docker
# ships resolute for: amd64/arm64/armhf start at 29.3.1, but s390x only carries
# 29.4.0-29.4.2, so 29.4.2 is the newest version common to all of them. This
# must run after OS_VERSION is resolved and before the banner so the reported
# Docker version stays accurate.
if [ "$OS_TYPE" = "ubuntu" ] && [ "$OS_VERSION" = "26.04" ]; then
	DOCKER_VERSION=29.4.2
fi

if [ "$OS_TYPE" = 'amzn' ]; then
    $SUDO_CMD dnf install -y findutils >/dev/null
fi

case "$OS_TYPE" in
arch | ubuntu | debian | raspbian | centos | fedora | rhel | ol | rocky | sles | opensuse-leap | opensuse-tumbleweed | almalinux | opencloudos | amzn | alpine) ;;
*)
	echo "This script only supports Debian, Redhat, Arch Linux, Alpine Linux, or SLES based operating systems for now."
	exit
	;;
esac

${reportDockerVersion()}
echo -e "---------------------------------------------"
echo "| CPU Architecture  | $SYS_ARCH"
echo "| Operating System  | $OS_TYPE $OS_VERSION"
echo "| Docker            | $DOCKER_VERSION_REPORT"
${isBuildServer ? 'echo "| Server Type       | Build Server"' : ""}
echo -e "---------------------------------------------\n"
echo -e "1. Installing required packages (curl, wget, git, jq, openssl). "

command_exists() {
	command -v "$@" > /dev/null 2>&1
}

${installUtilities()}

${
	!isBuildServer
		? `
echo -e "2. Validating ports. "
${validatePorts()}



echo -e "3. Installing RClone. "
${installRClone()}

echo -e "4. Installing Docker. "
${installDocker()}

echo -e "5. Setting up Docker Swarm"
${setupSwarm()}

echo -e "6. Setting up Network"
${setupNetwork()}

echo -e "7. Setting up Directories"
${setupMainDirectory()}
${setupDirectories()}

echo -e "8. Setting up ${proxyLabel}"
${createServerTraefikConfig()}

echo -e "9. Setting up Middlewares"
${createDefaultMiddlewares()}

echo -e "10. Setting up ${proxyLabel} Instance"
${enableHostSysctls()}
${createTraefikInstance()}
${enableTraefikBootStart()}

echo -e "11. Installing Nixpacks"
${installNixpacks()}

echo -e "12. Installing Buildpacks"
${installBuildpacks()}

echo -e "13. Installing Railpack"
${installRailpack()}

echo -e "14. Configuring permissions"
${setupPermissions()}
`
		: `
echo -e "2. Installing Docker. "
${installDocker()}

echo -e "3. Setting up Directories"
${setupMainDirectory()}
${setupDirectories()}

echo -e "4. Installing Nixpacks"
${installNixpacks()}

echo -e "5. Installing Buildpacks"
${installBuildpacks()}

echo -e "6. Installing Railpack"
${installRailpack()}

echo -e "7. Configuring permissions"
${setupPermissions()}
`
}
				`;

	return bashCommand;
};

const installRequirements = async (
	serverId: string,
	onData?: (data: any) => void,
) => {
	const client = new Client();
	const server = await findServerById(serverId);
	if (!server.sshKeyId) {
		onData?.("❌ No SSH Key found, please assign one to this server");
		throw new Error("No SSH Key found");
	}

	const isBuildServer = server.serverType === "build";

	return new Promise<void>((resolve, reject) => {
		let settled = false;
		const finish = (fn: () => void) => {
			if (settled) return;
			settled = true;
			fn();
		};
		client
			.once("ready", () => {
				const command = server.command || defaultCommand(isBuildServer);
				client.exec(command, (err, stream) => {
					if (err) {
						client.end();
						onData?.(err.message);
						finish(() => reject(err));
						return;
					}
					stream
						.on("close", (code: number | null, signal: string | null) => {
							client.end();
							if (code === 0) {
								finish(() => resolve());
							} else {
								const reason = signal
									? `Server setup terminated by signal ${signal}`
									: `Server setup failed with exit code ${code ?? "unknown"}`;
								onData?.(`\n❌ ${reason}\n`);
								finish(() => reject(new Error(reason)));
							}
						})
						.on("data", (data: string) => {
							onData?.(data.toString());
						})
						.stderr.on("data", (data) => {
							onData?.(data.toString());
						});
				});
			})
			.on("error", (err) => {
				client.end();
				if (err.level === "client-authentication") {
					const technicalDetail = `Error: ${err.message} ${err.level}`;
					const friendlyMessage = [
						"",
						"❌ Couldn't connect to your server — the SSH key was not accepted.",
						"",
						"This usually means the key doesn't match what's on the server, or the key format is invalid.",
						"",
						`Technical details: ${technicalDetail}`,
						"",
						"💡 Hints:",
						"  • Check that the SSH key you added in Dokploy is the same one installed on the server (e.g. in ~/.ssh/authorized_keys).",
						"  • Try generating a new SSH key in Dokploy and add only the public key to the server, then try again.",
						"  • Make sure to follow the instructions on the Setup Server Button on the SSH Keys tab",
					].join("\n");
					onData?.(friendlyMessage);
					finish(() =>
						reject(
							new Error(
								`Authentication failed: Invalid SSH private key. ${technicalDetail}`,
							),
						),
					);
				} else {
					const technicalDetail = `${err.message} ${err.level ?? ""}`.trim();
					const friendlyMessage = [
						"",
						"❌ Couldn't connect to your server.",
						"",
						"The connection failed before setup could run. Common causes: wrong IP or port, firewall blocking access, or the server is offline.",
						"",
						`Technical details: ${technicalDetail}`,
						"",
						"💡 Hints:",
						"  • Check that the server IP address and SSH port are correct and the server is powered on.",
						"  • If the server is in a private network, ensure Dokploy can reach it (VPN, firewall rules, or correct security groups).",
						"  • Make sure the SSH port (usually 22) is open and the SSH service is running on the server.",
					].join("\n");
					onData?.(friendlyMessage);
					finish(() =>
						reject(new Error(`SSH connection error: ${technicalDetail}`)),
					);
				}
			})
			.on("close", () => {
				finish(() =>
					reject(
						new Error("SSH connection closed before server setup completed"),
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

const setupDirectories = () => {
	const { SSH_PATH } = paths(true);
	const directories = Object.values(paths(true));

	const createDirsCommand = directories
		.map((dir) => `mkdir -p "${dir}"`)
		.join(" && ");
	const chmodCommand = `chmod 700 "${SSH_PATH}"`;

	// Migrate legacy /etc/dokploy/traefik -> /etc/dokploy/haproxy BEFORE mkdir -p creates
	// an empty /etc/dokploy/haproxy directory (otherwise [ ! -d "/etc/dokploy/haproxy" ] is always false).
	const migrateLegacyCommand = `
	if [ -d "/etc/dokploy/traefik" ] && [ ! -e "/etc/dokploy/haproxy" ]; then
		mv "/etc/dokploy/traefik" "/etc/dokploy/haproxy"
	fi
	if [ -f "/etc/dokploy/haproxy/traefik.yml" ] && [ ! -f "/etc/dokploy/haproxy/haproxy.yml" ]; then
		mv "/etc/dokploy/haproxy/traefik.yml" "/etc/dokploy/haproxy/haproxy.yml"
		sed -i 's|/etc/dokploy/traefik/|/etc/dokploy/haproxy/|g' "/etc/dokploy/haproxy/haproxy.yml"
	fi
	if [ -d "/etc/dokploy/haproxy/dynamic/certificates" ]; then
		for cert_yml in /etc/dokploy/haproxy/dynamic/certificates/*/certificate.yml; do
			[ -f "$cert_yml" ] || continue
			sed -i 's|/etc/dokploy/traefik/|/etc/dokploy/haproxy/|g' "$cert_yml"
		done
	fi
	`;

	const command = `
	${migrateLegacyCommand}
	${createDirsCommand}
	${chmodCommand}
	`;

	return command;
};

const setupMainDirectory = () => `
	# Check if the /etc/dokploy directory exists
	if [ -d /etc/dokploy ]; then
		echo "/etc/dokploy already exists ✅"
	else
		# Create the /etc/dokploy directory
		$SUDO_CMD mkdir -p /etc/dokploy
		echo "Directory /etc/dokploy created ✅"
	fi
	# Ensure the current user owns the directory
	if [ -n "$SUDO_CMD" ]; then
		$SUDO_CMD chown -R $CURRENT_USER:$CURRENT_USER /etc/dokploy
	fi
`;

export const setupSwarm = () => `
		# Check if the node is already part of a Docker Swarm
		if $SUDO_CMD docker info | grep -q 'Swarm: active'; then
			echo "Already part of a Docker Swarm ✅"
		else
			# Get IP address
			get_ip() {
				ip=""

				# Try IPv4 with multiple services (guard curl under set -e so fallbacks run)
				ip=$(curl -4s --connect-timeout 5 --max-time 8 https://ifconfig.io 2>/dev/null || true)

				if [ -z "$ip" ]; then
					ip=$(curl -4s --connect-timeout 5 --max-time 8 https://icanhazip.com 2>/dev/null || true)
				fi

				if [ -z "$ip" ]; then
					ip=$(curl -4s --connect-timeout 5 --max-time 8 https://ipecho.net/plain 2>/dev/null || true)
				fi

				# If no IPv4, try IPv6 with multiple services
				if [ -z "$ip" ]; then
					ip=$(curl -6s --connect-timeout 5 --max-time 8 https://ifconfig.io 2>/dev/null || true)

					if [ -z "$ip" ]; then
						ip=$(curl -6s --connect-timeout 5 --max-time 8 https://icanhazip.com 2>/dev/null || true)
					fi

					if [ -z "$ip" ]; then
						ip=$(curl -6s --connect-timeout 5 --max-time 8 https://ipecho.net/plain 2>/dev/null || true)
					fi
				fi

				if [ -z "$ip" ]; then
					echo "Error: Could not determine server IP address automatically (neither IPv4 nor IPv6)." >&2
					echo "Please set the ADVERTISE_ADDR environment variable manually." >&2
					echo "Example: export ADVERTISE_ADDR=<your-server-ip>" >&2
					exit 1
				fi

				echo "$ip"
			}
			advertise_addr=$(get_ip)
			echo "Advertise address: $advertise_addr"

			# Initialize Docker Swarm
			$SUDO_CMD docker swarm init --advertise-addr $advertise_addr
			echo "Swarm initialized ✅"
		fi
	`;

const isSwarmWorker = `[ "$($SUDO_CMD docker info --format '{{.Swarm.LocalNodeState}} {{.Swarm.ControlAvailable}}' 2>/dev/null)" = "active false" ]`;

export const setupNetwork = () => `
	# Check if the dokploy-network already exists
	if $SUDO_CMD docker network ls | grep -q 'dokploy-network'; then
		echo "Network dokploy-network already exists ✅"
	elif ${isSwarmWorker}; then
		echo "Swarm worker: dokploy-network is managed by the Swarm manager ✅"
	else
		# Create the dokploy-network if it doesn't exist
		if $SUDO_CMD docker network create --driver overlay --attachable dokploy-network; then
			echo "Network created ✅"
		else
			echo "Failed to create dokploy-network ❌" >&2
			exit 1
		fi
	fi
`;

const validatePorts = () => `
	# check if something is running on port 80
	if ss -tulnp | grep ':80 ' >/dev/null; then
		echo "Something is already running on port 80" >&2
	fi

	# check if something is running on port 443
	if ss -tulnp | grep ':443 ' >/dev/null; then
		echo "Something is already running on port 443" >&2
	fi
`;

const installUtilities = () => `

	case "$OS_TYPE" in
	arch)
		$SUDO_CMD pacman -Sy --noconfirm --needed unzip curl wget git git-lfs jq openssl >/dev/null || true
		;;
	alpine)
		$SUDO_CMD sed -i '\|^#.*community|s|^#||' /etc/apk/repositories
		$SUDO_CMD apk update >/dev/null
		$SUDO_CMD apk add curl wget git git-lfs jq openssl sudo unzip tar >/dev/null
		;;
	ubuntu | debian | raspbian)
		export DEBIAN_FRONTEND=noninteractive
		$SUDO_CMD apt-get update -y >/dev/null
		$SUDO_CMD apt-get install -y unzip curl wget git git-lfs jq openssl >/dev/null
		;;
	centos | fedora | rhel | ol | rocky | almalinux | opencloudos | amzn)
		if [ "$OS_TYPE" = "amzn" ]; then
			$SUDO_CMD dnf install -y wget git git-lfs jq openssl >/dev/null
		else
			if ! command -v dnf >/dev/null; then
				$SUDO_CMD yum install -y dnf >/dev/null
			fi
			if ! command -v curl >/dev/null; then
				$SUDO_CMD dnf install -y curl >/dev/null
			fi
			$SUDO_CMD dnf install -y wget git git-lfs jq openssl unzip >/dev/null
		fi
		;;
	sles | opensuse-leap | opensuse-tumbleweed)
		$SUDO_CMD zypper refresh >/dev/null
		$SUDO_CMD zypper install -y curl wget git git-lfs jq openssl >/dev/null
		;;
	*)
		echo "This script only supports Debian, Redhat, Arch Linux, or SLES based operating systems for now."
		exit
		;;
	esac
`;

const installDocker = () => `

# Detect if docker is installed via snap
if [ -x "$(command -v snap)" ]; then
    SNAP_DOCKER_INSTALLED=$(snap list docker >/dev/null 2>&1 && echo "true" || echo "false")
    if [ "$SNAP_DOCKER_INSTALLED" = "true" ]; then
        echo " - Docker is installed via snap."
        echo "   Please note that Dokploy does not support Docker installed via snap."
        echo "   Please remove Docker with snap (snap remove docker) and reexecute this script."
        exit 1
    fi
fi

echo -e "3. Check Docker Installation. "
if ! [ -x "$(command -v docker)" ]; then
    echo " - Docker is not installed. Installing Docker. It may take a while."
    case "$OS_TYPE" in
        "almalinux" | "rocky" | "centos" | "rhel" | "ol")
            $SUDO_CMD dnf config-manager --add-repo=https://download.docker.com/linux/centos/docker-ce.repo >/dev/null 2>&1
            $SUDO_CMD dnf install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null 2>&1
            if ! [ -x "$(command -v docker)" ]; then
                echo " - Docker could not be installed automatically. Please visit https://docs.docker.com/engine/install/ and install Docker manually to continue."
                exit 1
            fi
            $SUDO_CMD systemctl start docker >/dev/null 2>&1
            $SUDO_CMD systemctl enable docker >/dev/null 2>&1
            ;;
	"opencloudos")
            # Special handling for OpenCloud OS
            echo " - Installing Docker for OpenCloud OS..."
            $SUDO_CMD dnf install -y docker >/dev/null 2>&1
            if ! [ -x "$(command -v docker)" ]; then
                echo " - Docker could not be installed automatically. Please visit https://docs.docker.com/engine/install/ and install Docker manually to continue."
                exit 1
            fi

            # Remove --live-restore parameter from Docker configuration if it exists
            if [ -f "/etc/sysconfig/docker" ]; then
                echo " - Removing --live-restore parameter from Docker configuration..."
                $SUDO_CMD sed -i 's/--live-restore[^[:space:]]*//' /etc/sysconfig/docker >/dev/null 2>&1
                $SUDO_CMD sed -i 's/--live-restore//' /etc/sysconfig/docker >/dev/null 2>&1
                # Clean up any double spaces that might be left
                $SUDO_CMD sed -i 's/  */ /g' /etc/sysconfig/docker >/dev/null 2>&1
            fi

            $SUDO_CMD systemctl enable docker >/dev/null 2>&1
            $SUDO_CMD systemctl start docker >/dev/null 2>&1
            echo " - Docker configured for OpenCloud OS"
            ;;
        "alpine")
            $SUDO_CMD apk add docker docker-cli-compose >/dev/null 2>&1
            $SUDO_CMD rc-update add docker default >/dev/null 2>&1
            $SUDO_CMD service docker start >/dev/null 2>&1
            if ! [ -x "$(command -v docker)" ]; then
                echo " - Failed to install Docker with apk. Try to install it manually."
                echo "   Please visit https://wiki.alpinelinux.org/wiki/Docker for more information."
                exit 1
            fi
            ;;
        "arch")
            $SUDO_CMD pacman -Sy docker docker-compose --noconfirm >/dev/null 2>&1
            $SUDO_CMD systemctl enable docker.service >/dev/null 2>&1
            if ! [ -x "$(command -v docker)" ]; then
                echo " - Failed to install Docker with pacman. Try to install it manually."
                echo "   Please visit https://wiki.archlinux.org/title/docker for more information."
                exit 1
            fi
            ;;
        "amzn")
            $SUDO_CMD dnf install docker -y >/dev/null 2>&1
            DOCKER_CONFIG=/usr/local/lib/docker
            $SUDO_CMD mkdir -p $DOCKER_CONFIG/cli-plugins >/dev/null 2>&1
            $SUDO_CMD curl -sL https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m) -o $DOCKER_CONFIG/cli-plugins/docker-compose >/dev/null 2>&1
            $SUDO_CMD chmod +x $DOCKER_CONFIG/cli-plugins/docker-compose >/dev/null 2>&1
            $SUDO_CMD systemctl start docker >/dev/null 2>&1
            $SUDO_CMD systemctl enable docker >/dev/null 2>&1
            if ! [ -x "$(command -v docker)" ]; then
                echo " - Failed to install Docker with dnf. Try to install it manually."
                echo "   Please visit https://www.cyberciti.biz/faq/how-to-install-docker-on-amazon-linux-2/ for more information."
                exit 1
            fi
            ;;
        "fedora")
            if [ -x "$(command -v dnf5)" ]; then
                # dnf5 is available
                $SUDO_CMD dnf config-manager addrepo --from-repofile=https://download.docker.com/linux/fedora/docker-ce.repo --overwrite >/dev/null 2>&1
            else
                # dnf5 is not available, use dnf
                $SUDO_CMD dnf config-manager --add-repo=https://download.docker.com/linux/fedora/docker-ce.repo >/dev/null 2>&1
            fi
            $SUDO_CMD dnf install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null 2>&1
            if ! [ -x "$(command -v docker)" ]; then
                echo " - Docker could not be installed automatically. Please visit https://docs.docker.com/engine/install/ and install Docker manually to continue."
                exit 1
            fi
            $SUDO_CMD systemctl start docker >/dev/null 2>&1
            $SUDO_CMD systemctl enable docker >/dev/null 2>&1
            ;;
        *)
            if [ "$OS_TYPE" = "ubuntu" ] && [ "$OS_VERSION" = "24.10" ]; then
                echo "Docker automated installation is not supported on Ubuntu 24.10 (non-LTS release)."
                    echo "Please install Docker manually."
                exit 1
            fi

            if ! [ -x "$(command -v docker)" ]; then
                curl -s https://get.docker.com | $SUDO_CMD sh -s -- --version $DOCKER_VERSION 2>&1
                if ! [ -x "$(command -v docker)" ]; then
                    echo " - Docker installation failed."
                    echo "   Maybe your OS is not supported?"
                    echo " - Please visit https://docs.docker.com/engine/install/ and install Docker manually to continue."
                    exit 1
                fi
            fi
			if [ "$OS_TYPE" = "rocky" ]; then
				$SUDO_CMD systemctl start docker >/dev/null 2>&1
				$SUDO_CMD systemctl enable docker >/dev/null 2>&1
			fi

			if [ "$OS_TYPE" = "centos" ]; then
				$SUDO_CMD systemctl start docker >/dev/null 2>&1
				$SUDO_CMD systemctl enable docker >/dev/null 2>&1
			fi


    esac
    echo " - Docker installed successfully."
else
    echo " - Docker is installed."
fi
`;

const removeSwarmProviderAwk = `
/^providers:[[:space:]]*(#.*)?$/ { inProviders = 1; childIndent = -1; print; next }
/^providers:/ && /swarm/ { unsupported = 1 }
inProviders && /^[^[:space:]#]/ { inProviders = 0 }
skipping {
	if ($0 ~ /^[[:space:]]*$/) { blanks = blanks $0 "\\n"; next }
	match($0, /^[[:space:]]*/)
	if (RLENGTH > swarmIndent) { blanks = ""; next }
	skipping = 0; printf "%s", blanks; blanks = ""
}
inProviders && /^[[:space:]]+[^[:space:]#]/ {
	match($0, /^[[:space:]]*/)
	if (childIndent < 0) childIndent = RLENGTH
	if (RLENGTH == childIndent) {
		if ($0 ~ /^[[:space:]]*swarm:[[:space:]]*(#.*)?$/) { swarmIndent = RLENGTH; skipping = 1; removed = 1; next }
		if ($0 ~ /^[[:space:]]*swarm:[[:space:]]*[{][^{}]*[}][[:space:]]*(#.*)?$/) { removed = 1; next }
		if ($0 ~ /^[[:space:]]*[^[:space:]]?swarm[^[:space:]]?[[:space:]]*:/) unsupported = 1
	}
}
{ print }
END { printf "%s", blanks; if (unsupported) exit 2; exit !removed }
`;

export const createServerTraefikConfig = (
	traefikDir = "/etc/dokploy/haproxy",
) => {
	const config = getDefaultServerTraefikConfig();
	const workerConfig = getDefaultServerTraefikConfig(false);
	const configPath = `${traefikDir}/haproxy.yml`;

	return `
	if [ "${traefikDir}" = "/etc/dokploy/haproxy" ] && [ -d "/etc/dokploy/traefik" ] && [ ! -e "/etc/dokploy/haproxy" ]; then
		mv "/etc/dokploy/traefik" "/etc/dokploy/haproxy"
	fi
	if [ "${traefikDir}" = "/etc/dokploy/haproxy" ] && [ -f "/etc/dokploy/haproxy/traefik.yml" ] && [ ! -f "/etc/dokploy/haproxy/haproxy.yml" ]; then
		mv "/etc/dokploy/haproxy/traefik.yml" "/etc/dokploy/haproxy/haproxy.yml"
		sed -i 's|/etc/dokploy/traefik/|/etc/dokploy/haproxy/|g' "/etc/dokploy/haproxy/haproxy.yml"
	fi
	if [ "${traefikDir}" = "/etc/dokploy/haproxy" ] && [ -d "/etc/dokploy/haproxy/dynamic/certificates" ]; then
		for cert_yml in /etc/dokploy/haproxy/dynamic/certificates/*/certificate.yml; do
			[ -f "$cert_yml" ] || continue
			sed -i 's|/etc/dokploy/traefik/|/etc/dokploy/haproxy/|g' "$cert_yml"
		done
	fi
	mkdir -p "${traefikDir}/dynamic"
	if [ ! -f "${traefikDir}/dynamic/acme.json" ]; then
		touch "${traefikDir}/dynamic/acme.json"
	fi
	chmod 600 "${traefikDir}/dynamic/acme.json"
	if [ -f "${configPath}" ]; then
		echo "HAProxy config already exists ✅"
		if ${isSwarmWorker}; then
			(
				command -v flock > /dev/null && flock 9
				tmp=$(mktemp)
				trap 'rm -f "$tmp"' EXIT
				status=0
				awk '${removeSwarmProviderAwk}' "${configPath}" > "$tmp" || status=$?
				if [ "$status" -eq 0 ]; then
					cp "${configPath}" "${configPath}.bak"
					# Write in place: the file is bind-mounted, a new inode would not reach the container.
					cat "$tmp" > "${configPath}"
					echo "Removed Swarm provider from Traefik config (Swarm worker), backup at ${configPath}.bak ✅"
					if $SUDO_CMD docker container inspect ${HAPROXY_CONTAINER_NAME} > /dev/null 2>&1; then
						$SUDO_CMD docker restart ${HAPROXY_CONTAINER_NAME} > /dev/null
						echo "HAProxy restarted ✅"
					elif $SUDO_CMD docker container inspect ${LEGACY_TRAEFIK_CONTAINER_NAME} > /dev/null 2>&1; then
						$SUDO_CMD docker restart ${LEGACY_TRAEFIK_CONTAINER_NAME} > /dev/null
						echo "Traefik restarted ✅"
					fi
				elif [ "$status" -eq 2 ]; then
					echo "⚠️ Could not remove providers.swarm from ${configPath} automatically. Swarm workers can't use it, remove it manually and restart ${PROXY_CONTAINER_NAME}."
				fi
			) 9> /tmp/dokploy-traefik-config.lock
		fi
	elif ${isSwarmWorker}; then
		echo "${workerConfig}" > "${configPath}"
	else
		echo "${config}" > "${configPath}"
	fi
	`;
};

const createDefaultMiddlewares = () => {
	const config = getDefaultMiddlewares();
	const command = `
	if [ -f "/etc/dokploy/haproxy/dynamic/middlewares.yml" ]; then
		echo "Middlewares config already exists ✅"
	else
		echo "${config}" > /etc/dokploy/haproxy/dynamic/middlewares.yml
	fi
	`;
	return command;
};

export const installRClone = () => `
    if command_exists rclone; then
		echo "RClone already installed ✅"
	else
		curl https://rclone.org/install.sh | $SUDO_CMD bash
		RCLONE_VERSION=$(rclone --version | head -n 1 | awk '{print $2}' | sed 's/^v//')
		echo "RClone version $RCLONE_VERSION installed ✅"
	fi
`;

export const enableHostSysctls = () => {
	if (PROXY_ENGINE !== "haproxy" || process.env.DOKPLOY_SKIP_SYSCTL === "1") {
		return "";
	}
	return `
		(
			if [ "\${DOKPLOY_SKIP_SYSCTL:-0}" = "1" ] || ! command_exists sysctl; then
				exit 0
			fi
			has_bbr() {
				sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr
			}
			if ! has_bbr && command_exists modprobe; then
				$SUDO_CMD modprobe tcp_bbr 2>/dev/null || true
			fi
			network_setting() {
				current="$(sysctl -n "$1" 2>/dev/null)" || return 0
				value="$2"
				if [ "\${3:-}" = "minimum" ] && [ "$current" -gt "$value" ] 2>/dev/null; then
					value="$current"
				fi
				printf '%s = %s\\n' "$1" "$value"
			}
			cfg="/etc/sysctl.d/99-dokploy-haproxy.conf"
			$SUDO_CMD mkdir -p /etc/sysctl.d >/dev/null 2>&1 || exit 0
			tmp="$(mktemp /tmp/dokploy-sysctl.XXXXXX)" || exit 0
			trap 'rm -f "$tmp"' EXIT
			{
				if has_bbr; then
					network_setting net.core.default_qdisc fq
					network_setting net.ipv4.tcp_congestion_control bbr
				fi
				network_setting net.ipv4.tcp_syncookies 1
				network_setting net.core.somaxconn 65535 minimum
				network_setting net.core.netdev_max_backlog 32768 minimum
				network_setting net.ipv4.tcp_max_syn_backlog 65535 minimum
				network_setting net.core.rmem_max 16777216 minimum
				network_setting net.core.wmem_max 16777216 minimum
				network_setting net.ipv4.tcp_fastopen 3
				network_setting net.ipv4.tcp_slow_start_after_idle 0
				if [ "$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || true)" = "1" ]; then
					network_setting net.ipv4.tcp_tw_reuse 1
				fi
				case "$(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null || true)" in
					32768[[:space:]]*60999|16384[[:space:]]*65535)
						network_setting net.ipv4.ip_local_port_range "16384 65535" ;;
				esac
			} > "$tmp" || exit 0
			if [ -s "$tmp" ] && ! cmp -s "$tmp" "$cfg" 2>/dev/null; then
				$SUDO_CMD cp "$tmp" "$cfg" >/dev/null 2>&1 || exit 0
				$SUDO_CMD chmod 0644 "$cfg" >/dev/null 2>&1 || true
				$SUDO_CMD sysctl --system >/dev/null 2>&1 || $SUDO_CMD sysctl -p "$cfg" >/dev/null 2>&1 || true
				echo "Applied Linux TCP/QUIC sysctl tuning ✅"
			fi
		) || true
	`;
};

export const createTraefikInstance = () => {
	const proxyImage = getProxyImageName();
	const quotedProxyImage = quote([proxyImage]);
	const proxyName = PROXY_CONTAINER_NAME;
	const proxyLabel = PROXY_ENGINE === "haproxy" ? "HAProxy" : "Traefik";
	const proxyVersion =
		PROXY_ENGINE === "haproxy" ? HAPROXY_VERSION : TRAEFIK_VERSION;
	const command = `
		# Pre-verify/pull proxy image BEFORE stopping any existing proxy so failures never leave the server without a proxy.
		if ! $SUDO_CMD docker image inspect ${quotedProxyImage} > /dev/null 2>&1; then
			$SUDO_CMD docker pull ${quotedProxyImage}
		fi

		SYSTEM_NET_IDS=""
		for sys_net in dokploy-network ingress docker_gwbridge bridge host none; do
			sys_id="$($SUDO_CMD docker network inspect --format '{{.Id}}' "$sys_net" 2>/dev/null || true)"
			[ -n "$sys_id" ] && SYSTEM_NET_IDS="$SYSTEM_NET_IDS $sys_id"
		done
		RAW_EXTRA_NETS=""
		PRESERVED_ENV_FILE=""
		PRESERVED_PORTS=""
		PREV_PROXY_RESTORE_NAME=""
		PREV_PROXY_BACKUP_NAME=""
		RS_CHAR="$(printf '\\036')"

		capture_proxy_settings() {
			p_kind="$1"
			p_name="$2"
			[ -z "$PRESERVED_ENV_FILE" ] || return 0
			base_env_tmp="$(umask 077 && mktemp /tmp/dokploy-proxy-base.XXXXXX)" || return 0
			PRESERVED_ENV_FILE="$(umask 077 && mktemp /tmp/dokploy-proxy-env.XXXXXX)" || { rm -f "$base_env_tmp"; return 0; }
			if [ "$p_kind" = "container" ]; then
				old_img="$($SUDO_CMD docker container inspect --format '{{.Image}}' "$p_name" 2>/dev/null || true)"
				[ -n "$old_img" ] && $SUDO_CMD docker image inspect --format "{{range .Config.Env}}{{.}}\${RS_CHAR}{{end}}" "$old_img" > "$base_env_tmp" 2>/dev/null || true
				$SUDO_CMD docker container inspect --format "{{range .Config.Env}}{{.}}\${RS_CHAR}{{end}}" "$p_name" 2>/dev/null | awk -v RS="$RS_CHAR" '
					FILENAME == ARGV[1] { if (length($0) > 0) base[$0] = 1; next }
					length($0) == 0 { next }
					{
						if ($0 in base) next
						eq = index($0, "=")
						if (eq <= 1) next
						key = substr($0, 1, eq - 1)
						if (key == "PATH" || key == "HAPROXY_VERSION" || key == "HAPROXY_SHA256" || key == "HAPROXY_URL" || key == "HAPROXY_UID" || key == "HAPROXY_GID") next
						if (index($0, "\\n") > 0 || index($0, "\\r") > 0) next
						if (!seen_key[key]++) print $0
					}
				' "$base_env_tmp" - > "$PRESERVED_ENV_FILE" || true
				PRESERVED_PORTS="$($SUDO_CMD docker container inspect --format '{{range $p, $conf := .HostConfig.PortBindings}}{{range $conf}}{{if .HostPort}}{{.HostIp}}|{{.HostPort}}|{{$p}}{{"\\n"}}{{end}}{{end}}{{end}}' "$p_name" 2>/dev/null | awk -F'|' '
					NF == 3 {
						hip = $1; hport = $2; tproto = $3
						if (hport !~ /^[1-9][0-9]*$/ || hport+0 > 65535) next
						if (tproto == "${TRAEFIK_PORT}/tcp" || tproto == "${TRAEFIK_SSL_PORT}/tcp" || tproto == "${TRAEFIK_HTTP3_PORT}/udp") next
						split(tproto, tp, "/")
						proto = (tp[2] != "" ? tp[2] : "tcp")
						if ((hport == "${TRAEFIK_PORT}" && proto == "tcp") || (hport == "${TRAEFIK_SSL_PORT}" && proto == "tcp") || (hport == "${TRAEFIK_HTTP3_PORT}" && proto == "udp")) next
						if (hip == "" || hip == "0.0.0.0" || hip == "::") spec = hport ":" tproto
						else if (index(hip, ":") > 0 && substr(hip, 1, 1) != "[") spec = "[" hip "]:" hport ":" tproto
						else spec = hip ":" hport ":" tproto
						if (!seen[spec]++) print spec
					}
				' || true)"
			else
				old_img="$($SUDO_CMD docker service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' "$p_name" 2>/dev/null || true)"
				[ -n "$old_img" ] && $SUDO_CMD docker image inspect --format "{{range .Config.Env}}{{.}}\${RS_CHAR}{{end}}" "$old_img" > "$base_env_tmp" 2>/dev/null || true
				$SUDO_CMD docker service inspect --format "{{range .Spec.TaskTemplate.ContainerSpec.Env}}{{.}}\${RS_CHAR}{{end}}" "$p_name" 2>/dev/null | awk -v RS="$RS_CHAR" '
					FILENAME == ARGV[1] { if (length($0) > 0) base[$0] = 1; next }
					length($0) == 0 { next }
					{
						if ($0 in base) next
						eq = index($0, "=")
						if (eq <= 1) next
						key = substr($0, 1, eq - 1)
						if (key == "PATH" || key == "HAPROXY_VERSION" || key == "HAPROXY_SHA256" || key == "HAPROXY_URL" || key == "HAPROXY_UID" || key == "HAPROXY_GID") next
						if (index($0, "\\n") > 0 || index($0, "\\r") > 0) next
						if (!seen_key[key]++) print $0
					}
				' "$base_env_tmp" - > "$PRESERVED_ENV_FILE" || true
				PRESERVED_PORTS="$($SUDO_CMD docker service inspect --format '{{range .Spec.EndpointSpec.Ports}}{{if .PublishedPort}}|{{.PublishedPort}}|{{.TargetPort}}/{{if .Protocol}}{{.Protocol}}{{else}}tcp{{end}}{{"\\n"}}{{end}}{{end}}' "$p_name" 2>/dev/null | awk -F'|' '
					NF == 3 {
						hip = $1; hport = $2; tproto = $3
						if (hport !~ /^[1-9][0-9]*$/ || hport+0 > 65535) next
						if (tproto == "${TRAEFIK_PORT}/tcp" || tproto == "${TRAEFIK_SSL_PORT}/tcp" || tproto == "${TRAEFIK_HTTP3_PORT}/udp") next
						split(tproto, tp, "/")
						proto = (tp[2] != "" ? tp[2] : "tcp")
						if ((hport == "${TRAEFIK_PORT}" && proto == "tcp") || (hport == "${TRAEFIK_SSL_PORT}" && proto == "tcp") || (hport == "${TRAEFIK_HTTP3_PORT}" && proto == "udp")) next
						spec = hport ":" tproto
						if (!seen[spec]++) print spec
					}
				' || true)"
			fi
			rm -f "$base_env_tmp"
		}

	    # Migrate legacy Swarm service if present (preserving env, ports, and both service-level overlay networks AND runtime task-attached bridge networks)
		if $SUDO_CMD docker service inspect dokploy-traefik > /dev/null 2>&1; then
			capture_proxy_settings service dokploy-traefik
			RAW_EXTRA_NETS="$RAW_EXTRA_NETS $($SUDO_CMD docker service inspect --format '{{range .Spec.TaskTemplate.Networks}}{{.Target}} {{end}}' dokploy-traefik 2>/dev/null || true)"
			for cid in $($SUDO_CMD docker ps --filter "name=^/?dokploy-traefik\\." -q 2>/dev/null || true); do
				RAW_EXTRA_NETS="$RAW_EXTRA_NETS $($SUDO_CMD docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" 2>/dev/null || true)"
			done
			echo "Migrating legacy Traefik service to standalone ${proxyLabel}..."
			$SUDO_CMD docker service rm dokploy-traefik
			sleep 8
		fi
		if $SUDO_CMD docker service inspect ${proxyName} > /dev/null 2>&1; then
			capture_proxy_settings service ${proxyName}
			RAW_EXTRA_NETS="$RAW_EXTRA_NETS $($SUDO_CMD docker service inspect --format '{{range .Spec.TaskTemplate.Networks}}{{.Target}} {{end}}' ${proxyName} 2>/dev/null || true)"
			for cid in $($SUDO_CMD docker ps --filter "name=^/?${proxyName}\\." -q 2>/dev/null || true); do
				RAW_EXTRA_NETS="$RAW_EXTRA_NETS $($SUDO_CMD docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" 2>/dev/null || true)"
			done
			echo "Migrating ${proxyLabel} service to Standalone..."
			$SUDO_CMD docker service rm ${proxyName}
			sleep 8
			echo "${proxyLabel} migrated to Standalone ✅"
		fi
		${
			proxyName !== LEGACY_TRAEFIK_CONTAINER_NAME
				? `if $SUDO_CMD docker container inspect ${LEGACY_TRAEFIK_CONTAINER_NAME} > /dev/null 2>&1; then
			capture_proxy_settings container ${LEGACY_TRAEFIK_CONTAINER_NAME}
			RAW_EXTRA_NETS="$RAW_EXTRA_NETS $($SUDO_CMD docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{if ne $k "dokploy-network"}}{{$k}} {{end}}{{end}}' ${LEGACY_TRAEFIK_CONTAINER_NAME} 2>/dev/null || true)"
			echo "Stopping legacy ${LEGACY_TRAEFIK_CONTAINER_NAME} container before starting ${proxyName} (keeping previous for rollback)..."
			$SUDO_CMD docker rm -f ${LEGACY_TRAEFIK_CONTAINER_NAME}-previous >/dev/null 2>&1 || true
			$SUDO_CMD docker stop ${LEGACY_TRAEFIK_CONTAINER_NAME} >/dev/null 2>&1 || true
			if $SUDO_CMD docker rename ${LEGACY_TRAEFIK_CONTAINER_NAME} ${LEGACY_TRAEFIK_CONTAINER_NAME}-previous >/dev/null 2>&1; then
				PREV_PROXY_RESTORE_NAME="${LEGACY_TRAEFIK_CONTAINER_NAME}"
				PREV_PROXY_BACKUP_NAME="${LEGACY_TRAEFIK_CONTAINER_NAME}-previous"
			else
				$SUDO_CMD docker rm -f ${LEGACY_TRAEFIK_CONTAINER_NAME} >/dev/null 2>&1 || true
			fi
		fi`
				: ""
		}

		if $SUDO_CMD docker container inspect ${proxyName} > /dev/null 2>&1; then
			[ -n "$PRESERVED_ENV_FILE" ] && rm -f "$PRESERVED_ENV_FILE" || true
			if [ "$($SUDO_CMD docker container inspect -f '{{.State.Running}}' ${proxyName} 2>/dev/null)" != "true" ]; then
				$SUDO_CMD docker start ${proxyName}
				echo "${proxyLabel} started ✅"
			else
				echo "${proxyLabel} already exists ✅"
			fi
		else
			# Create the ${proxyName} container directly on dokploy-network with both proxy aliases.
			# Build arguments via POSIX positional parameters in a subshell (no eval, no parent $@ mutation) so sysctl values with spaces stay intact.
			if ! (
				set -- -d \\
					--name ${proxyName} \\
					--restart always \\
					--network dokploy-network \\
					--network-alias ${HAPROXY_CONTAINER_NAME} \\
					--network-alias ${LEGACY_TRAEFIK_CONTAINER_NAME} \\
					-v /etc/dokploy/haproxy/haproxy.yml:/etc/haproxy/haproxy.yml:ro \\
					-v /etc/dokploy/haproxy/dynamic:/etc/dokploy/haproxy/dynamic \\
					-v /var/run/docker.sock:/var/run/docker.sock \\
					-p ${TRAEFIK_SSL_PORT}:${TRAEFIK_SSL_PORT} \\
					-p ${TRAEFIK_PORT}:${TRAEFIK_PORT} \\
					-p ${TRAEFIK_HTTP3_PORT}:${TRAEFIK_HTTP3_PORT}/udp
				if [ -n "$PRESERVED_ENV_FILE" ] && [ -s "$PRESERVED_ENV_FILE" ]; then
					set -- --env-file "$PRESERVED_ENV_FILE" "$@"
				fi
				if [ -n "$PRESERVED_PORTS" ]; then
					old_ifs="$IFS"
					nl="$(printf '\\n_')"
					IFS="\${nl%_}"
					set -f
					for port_spec in $PRESERVED_PORTS; do
						[ -n "$port_spec" ] && set -- -p "$port_spec" "$@"
					done
					set +f
					IFS="$old_ifs"
				fi
				${
					PROXY_ENGINE === "haproxy" && HAPROXY_NOFILE > 0
						? `nofile_target=${HAPROXY_NOFILE}
				nr_open="$(cat /proc/sys/fs/nr_open 2>/dev/null || true)"
				if [ -n "$nr_open" ] && [ "$nr_open" -gt 0 ] 2>/dev/null && [ "$nofile_target" -gt "$nr_open" ] 2>/dev/null; then
					nofile_target="$nr_open"
				fi
				for cand in "$nofile_target" 524288 262144 65536; do
					if [ "$cand" -gt "$nofile_target" ] 2>/dev/null; then
						continue
					fi
					if $SUDO_CMD docker run --rm --entrypoint /bin/true --ulimit "nofile=\${cand}:\${cand}" ${quotedProxyImage} >/dev/null 2>&1; then
						set -- --ulimit "nofile=\${cand}:\${cand}" "$@"
						break
					fi
				done`
						: ""
				}
				${
					PROXY_ENGINE === "haproxy" &&
					Object.keys(HAPROXY_CONTAINER_SYSCTLS).length > 0
						? `if [ "\${DOKPLOY_SKIP_SYSCTL:-0}" != "1" ]; then
					${Object.entries(HAPROXY_CONTAINER_SYSCTLS)
						.map(([k, v]) =>
							k === "net.ipv4.tcp_tw_reuse"
								? `if [ "$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || true)" = "1" ] && $SUDO_CMD docker run --rm --entrypoint /bin/true --sysctl "${k}=${v}" ${quotedProxyImage} >/dev/null 2>&1; then set -- --sysctl "${k}=${v}" "$@"; fi`
								: `if $SUDO_CMD docker run --rm --entrypoint /bin/true --sysctl "${k}=${v}" ${quotedProxyImage} >/dev/null 2>&1; then set -- --sysctl "${k}=${v}" "$@"; fi`,
						)
						.join("\n\t\t\t\t\t")}
				fi`
						: ""
				}
				$SUDO_CMD docker run "$@" ${quotedProxyImage}
			); then
				[ -n "$PRESERVED_ENV_FILE" ] && rm -f "$PRESERVED_ENV_FILE" || true
				if [ -n "$PREV_PROXY_BACKUP_NAME" ]; then
					echo "New ${proxyName} failed to start; restoring \${PREV_PROXY_RESTORE_NAME}..." >&2
					$SUDO_CMD docker rm -f ${proxyName} >/dev/null 2>&1 || true
					$SUDO_CMD docker rename "$PREV_PROXY_BACKUP_NAME" "$PREV_PROXY_RESTORE_NAME" >/dev/null 2>&1 || true
					$SUDO_CMD docker start "$PREV_PROXY_RESTORE_NAME" >/dev/null 2>&1 || true
				fi
				exit 1
			fi
			[ -n "$PRESERVED_ENV_FILE" ] && rm -f "$PRESERVED_ENV_FILE" || true

			if [ -n "$PREV_PROXY_BACKUP_NAME" ]; then
				sleep 3
				if [ "$($SUDO_CMD docker container inspect -f '{{.State.Running}}' ${proxyName} 2>/dev/null || echo false)" != "true" ]; then
					echo "New ${proxyName} crashed after start; restoring \${PREV_PROXY_RESTORE_NAME}..." >&2
					$SUDO_CMD docker rm -f ${proxyName} >/dev/null 2>&1 || true
					$SUDO_CMD docker rename "$PREV_PROXY_BACKUP_NAME" "$PREV_PROXY_RESTORE_NAME" >/dev/null 2>&1 || true
					$SUDO_CMD docker start "$PREV_PROXY_RESTORE_NAME" >/dev/null 2>&1 || true
					exit 1
				fi
				$SUDO_CMD docker rm -f "$PREV_PROXY_BACKUP_NAME" >/dev/null 2>&1 || true
			fi

			SEEN_NET_IDS=" $SYSTEM_NET_IDS "
			set -f
			for cand_net in $RAW_EXTRA_NETS; do
				case "$cand_net" in
					""|dokploy-network|ingress|docker_gwbridge|bridge|host|none) continue ;;
				esac
				canon_id="$($SUDO_CMD docker network inspect --format '{{.Id}}' "$cand_net" 2>/dev/null || true)"
				[ -n "$canon_id" ] || continue
				case "$SEEN_NET_IDS" in
					*" $canon_id "*) continue ;;
				esac
				SEEN_NET_IDS="\${SEEN_NET_IDS}\${canon_id} "
				$SUDO_CMD docker network connect "$cand_net" ${proxyName} >/dev/null 2>&1 || true
			done
			set +f

			echo "${proxyLabel} version ${proxyVersion} installed ✅"
		fi
	`;

	return command;
};

export const enableTraefikBootStart = () => {
	const proxyName = PROXY_CONTAINER_NAME;
	const proxyLabel = PROXY_ENGINE === "haproxy" ? "HAProxy" : "Traefik";
	const cleanupLegacyUnits =
		proxyName !== LEGACY_TRAEFIK_CONTAINER_NAME
			? `
		$SUDO_CMD systemctl disable --now ${LEGACY_TRAEFIK_CONTAINER_NAME}.timer ${LEGACY_TRAEFIK_CONTAINER_NAME}.service >/dev/null 2>&1 || true
		$SUDO_CMD rm -f /etc/systemd/system/${LEGACY_TRAEFIK_CONTAINER_NAME}.service /etc/systemd/system/${LEGACY_TRAEFIK_CONTAINER_NAME}.timer`
			: "";
	return `
	if [ -d /run/systemd/system ]; then${cleanupLegacyUnits}
		$SUDO_CMD tee /etc/systemd/system/${proxyName}.service > /dev/null <<'EOF'
[Unit]
Description=Start ${proxyName} when Docker failed to start it
After=docker.service
Requisite=docker.service

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'for i in $$(seq 1 90); do [ -z "$$(docker inspect -f "{{.State.Error}}" ${proxyName} 2>/dev/null)" ] && exit 0; docker start ${proxyName} >/dev/null 2>&1 && exit 0; sleep 2; done; exit 1'

[Install]
WantedBy=multi-user.target
EOF
		$SUDO_CMD tee /etc/systemd/system/${proxyName}.timer > /dev/null <<'EOF'
[Unit]
Description=Check ${proxyName} every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min

[Install]
WantedBy=timers.target
EOF
		$SUDO_CMD systemctl daemon-reload
		$SUDO_CMD systemctl enable ${proxyName}.service > /dev/null 2>&1
		$SUDO_CMD systemctl enable --now ${proxyName}.timer > /dev/null 2>&1
		echo "${proxyLabel} start at boot enabled ✅"
	else
		echo "${proxyLabel} start at boot skipped, systemd not found"
	fi
`;
};

const installNixpacks = () => `
	if command_exists nixpacks; then
		echo "Nixpacks already installed ✅"
	else
	    export NIXPACKS_VERSION=1.41.0
        $SUDO_CMD bash -c "$(curl -fsSL https://nixpacks.com/install.sh)"
		echo "Nixpacks version $NIXPACKS_VERSION installed ✅"
	fi
`;

const installRailpack = () => `
	if command_exists railpack; then
		echo "Railpack already installed ✅"
	else
	    export RAILPACK_VERSION=0.46.1
		$SUDO_CMD bash -c "$(curl -fsSL https://railpack.com/install.sh)"
		echo "Railpack version $RAILPACK_VERSION installed ✅"
	fi
`;

const setupPermissions = () => `
	# Add user to docker group if not root
	if [ -n "$SUDO_CMD" ]; then
		if ! groups $CURRENT_USER | grep -qw docker; then
			$SUDO_CMD usermod -aG docker $CURRENT_USER
			echo "User $CURRENT_USER added to docker group ✅"
		else
			echo "User $CURRENT_USER already in docker group ✅"
		fi
		# Ensure the user owns the dokploy directory
		$SUDO_CMD chown -R $CURRENT_USER:$CURRENT_USER /etc/dokploy
		echo "Permissions configured for $CURRENT_USER ✅"
	else
		echo "Running as root, no extra permissions needed ✅"
	fi
`;

const installBuildpacks = () => `
	SUFFIX=""
	if [ "$SYS_ARCH" = "aarch64" ] || [ "$SYS_ARCH" = "arm64" ]; then
		SUFFIX="-arm64"
	fi
	if command_exists pack; then
		echo "Buildpacks already installed ✅"
	else
		BUILDPACKS_VERSION=0.41.0
		curl -sSL "https://github.com/buildpacks/pack/releases/download/v$BUILDPACKS_VERSION/pack-v$BUILDPACKS_VERSION-linux$SUFFIX.tgz" | $SUDO_CMD tar -C /usr/local/bin/ --no-same-owner -xzv pack
		echo "Buildpacks version $BUILDPACKS_VERSION installed ✅"
	fi
`;
