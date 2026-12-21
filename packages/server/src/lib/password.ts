interface BunPasswordRuntime {
	password?: {
		hash: (
			password: string,
			options: { algorithm: "bcrypt"; cost: number },
		) => Promise<string>;
		verify: (password: string | Uint8Array, hash: string) => Promise<boolean>;
	};
}

const getBunPassword = () =>
	(globalThis as unknown as { Bun?: BunPasswordRuntime }).Bun?.password;

type BcryptFallback = {
	hash: (password: string, saltOrRounds: number) => Promise<string>;
	compare: (password: string, encrypted: string) => Promise<boolean>;
};

let bcryptFallbackPromise: Promise<BcryptFallback> | null = null;

const loadBcryptFallback = async (): Promise<BcryptFallback> => {
	if (!bcryptFallbackPromise) {
		// Indirect specifier keeps Node's native bcrypt addon out of Bun production bundles.
		const pkg = "bcrypt";
		bcryptFallbackPromise = import(pkg).then(
			(mod) => (mod.default ?? mod) as BcryptFallback,
		);
	}
	return bcryptFallbackPromise;
};

const BCRYPT_MAX_BYTES = 72;

/**
 * Truncates a string to at most 72 UTF-8 bytes without splitting a multi-byte codepoint.
 * Matches standard OpenBSD/Node/Go bcrypt's 72-byte key limit so hashes created under Bun
 * remain 100% interoperable with Node `bcrypt` and Go `x/crypto/bcrypt`.
 */
const truncateToBcryptLimit = (password: string): string => {
	const buf = Buffer.from(password, "utf8");
	if (buf.length <= BCRYPT_MAX_BYTES) {
		return password;
	}
	let end = BCRYPT_MAX_BYTES;
	// Step back over any trailing UTF-8 continuation bytes (10xxxxxx) and the interrupted lead byte.
	if ((buf[end] ?? 0) >= 0x80 && (buf[end] ?? 0) < 0xc0) {
		while (
			end > 0 &&
			(buf[end - 1] ?? 0) >= 0x80 &&
			(buf[end - 1] ?? 0) < 0xc0
		) {
			end--;
		}
		if (end > 0) end--;
	}
	return buf.subarray(0, end).toString("utf8");
};

/**
 * Hashes a password using bcrypt (cost 10 by default).
 * Uses Bun's native off-thread `Bun.password.hash` when running on Bun so
 * password hashing never blocks the main event loop and requires no native C++ addons.
 */
export const hashPassword = async (
	password: string,
	cost = 10,
): Promise<string> => {
	const normalized = truncateToBcryptLimit(password);
	const bunPassword = getBunPassword();
	if (bunPassword) {
		return bunPassword.hash(normalized, { algorithm: "bcrypt", cost });
	}
	const bcrypt = await loadBcryptFallback();
	return bcrypt.hash(normalized, cost);
};

/**
 * Verifies a plaintext password against a stored bcrypt hash ($2a$/$2b$/$2y$).
 * Uses Bun's native off-thread `Bun.password.verify` when running on Bun.
 * For passwords exceeding 72 UTF-8 bytes, checks both exact input and the
 * 72-byte truncated form so legacy Node/Go bcrypt hashes continue to verify seamlessly.
 */
export const verifyPassword = async (
	password: string,
	hash: string | null | undefined,
): Promise<boolean> => {
	if (!hash) {
		return false;
	}
	const bunPassword = getBunPassword();
	if (bunPassword) {
		try {
			if (await bunPassword.verify(password, hash)) {
				return true;
			}
		} catch {
			// Bun's bcrypt verifier can throw on inputs >72 bytes or malformed hashes;
			// fall through to 72-byte truncation checks when the password exceeds the limit.
		}
		const utf8Bytes = Buffer.from(password, "utf8");
		if (utf8Bytes.length > BCRYPT_MAX_BYTES && /^\$2[aby]\$/.test(hash)) {
			const truncated = truncateToBcryptLimit(password);
			try {
				if (await bunPassword.verify(truncated, hash)) {
					return true;
				}
			} catch {
				// Ignore and try raw 72-byte slice next (matches OpenBSD/Node mid-codepoint truncation).
			}
			if (Buffer.byteLength(truncated, "utf8") < BCRYPT_MAX_BYTES) {
				try {
					return await bunPassword.verify(
						utf8Bytes.subarray(0, BCRYPT_MAX_BYTES),
						hash,
					);
				} catch {
					return false;
				}
			}
		}
		return false;
	}
	const bcrypt = await loadBcryptFallback();
	try {
		return await bcrypt.compare(password, hash);
	} catch {
		return false;
	}
};
