/** A browser has no host name to give; the SMTP relay that asks for one cannot open a socket there either. */
export function hostname(): never {
  throw new Error("os.hostname is not available in the browser playground");
}
