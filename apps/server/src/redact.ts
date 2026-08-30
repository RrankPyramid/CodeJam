const bearerPattern = /Bearer\s+[A-Za-z0-9._~+/=-]+/g;
const assignmentPattern =
  /\b(ARK_API_KEY|OPENAI_API_KEY|AK|SK|password|token)=([^\s"'`]+)/gi;

/**
 * Removes configured and pattern-matched secrets. Trace and snapshot metadata
 * pass through this before they are persisted, so stored evidence never has to
 * be re-sanitised on the way out to the browser.
 */
export class Redactor {
  private readonly secrets: string[];

  constructor(secrets: string[] = []) {
    this.secrets = secrets.filter((secret) => secret.length > 0);
  }

  text(value: string): string {
    let redacted = value;
    for (const secret of this.secrets) {
      redacted = redacted.split(secret).join("[REDACTED]");
    }
    return redacted
      .replace(bearerPattern, "Bearer [REDACTED]")
      .replace(assignmentPattern, "$1=[REDACTED]");
  }

  optional(value: string | null | undefined): string | null {
    return value ? this.text(value) : null;
  }

  metadata(value: Record<string, unknown>): Record<string, unknown> {
    return this.value(value) as Record<string, unknown>;
  }

  private value(input: unknown): unknown {
    if (typeof input === "string") return this.text(input);
    if (Array.isArray(input)) return input.map((item) => this.value(item));
    if (input && typeof input === "object") {
      return Object.fromEntries(
        Object.entries(input as Record<string, unknown>).map(([key, item]) => [
          key,
          this.value(item),
        ]),
      );
    }
    return input;
  }
}
