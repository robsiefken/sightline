declare module 'net-snmp' {
  interface SessionOptions {
    port?: number;
    retries?: number;
    timeout?: number;
    transport?: string;
    version?: number;
  }
  interface Varbind {
    value: unknown;
  }
  interface Session {
    get(oids: string[], callback: (error: Error | null, varbinds: Varbind[]) => void): void;
    close(): void;
    on(event: string, listener: (...args: any[]) => void): this;
  }
  const snmp: {
    Version2c: number;
    SecurityLevel: { noAuthNoPriv: number; authNoPriv: number; authPriv: number; [key: string]: unknown };
    AuthProtocols: Record<string, number>;
    PrivProtocols: Record<string, number>;
    createSession(target: string, community: string, options?: SessionOptions): Session;
    createV3Session(target: string, user: Record<string, unknown>, options?: SessionOptions): Session;
    isVarbindError(varbind: Varbind): boolean;
  };
  export default snmp;
}
