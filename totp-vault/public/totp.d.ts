export function normalizeBase32(input: string): string;
export function base32Decode(input: string): Uint8Array;
export function validatePeriod(value?: number | string): number;
export function parseOtpauth(url: string): { issuer: string; account: string; secret: string; period: number };
export function hotp(secretBase32: string, counter: number, digits?: number): Promise<string>;
export function totp(secretBase32: string, timeMs?: number, digits?: number, period?: number): Promise<string>;
export function secondsLeft(timeMs?: number, period?: number): number;
