interface BunPasswordRuntime {
	password?: {
		hash: (
			password: string,
			options: { algorithm: "bcrypt"; cost: number },
		) => Promise<string>;
		verify: (password: string, hash: string) => Promise<boolean>;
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

/**
 * Hashes a password using bcrypt (cost 10 by default).
 * Uses Bun's native off-thread `Bun.password.hash` when running on Bun so
 * password hashing never blocks the main event loop and requires no native C++ addons.
 */
export const hashPassword = async (
	password: string,
	cost = 10,
): Promise<string> => {
	const bunPassword = getBunPassword();
	if (bunPassword) {
		return bunPassword.hash(password, { algorithm: "bcrypt", cost });
	}
	const bcrypt = await loadBcryptFallback();
	return bcrypt.hash(password, cost);
};

/**
 * Verifies a plaintext password against a stored bcrypt hash ($2a$/$2b$/$2y$).
 * Uses Bun's native off-thread `Bun.password.verify` when running on Bun.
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
			return await bunPassword.verify(password, hash);
		} catch {
			return false;
		}
	}
	const bcrypt = await loadBcryptFallback();
	try {
		return await bcrypt.compare(password, hash);
	} catch {
		return false;
	}
};
