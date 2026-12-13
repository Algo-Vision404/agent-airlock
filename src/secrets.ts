/**
 * Downstream credentials are resolved by reference at call time and never stored in the database,
 * logs, ledger or fixtures. The default provider reads environment variables. A KMS or vault
 * provider implements the same interface.
 */
export interface SecretProvider {
  get(ref: string): Promise<string>;
}

export class EnvSecretProvider implements SecretProvider {
  constructor(private readonly env: NodeJS.ProcessEnv = process.env) {}

  async get(ref: string): Promise<string> {
    if (!/^[A-Za-z0-9_.-]{1,80}$/.test(ref)) throw new Error('invalid secret reference');
    const name = `AIRLOCK_SECRET_${ref.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`;
    const v = this.env[name];
    if (!v) throw new Error('secret not available');
    return v;
  }
}

/** In-memory provider for tests. */
export class StaticSecretProvider implements SecretProvider {
  constructor(private readonly values: Record<string, string>) {}
  async get(ref: string): Promise<string> {
    const v = this.values[ref];
    if (!v) throw new Error('secret not available');
    return v;
  }
}
