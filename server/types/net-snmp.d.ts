declare module 'net-snmp' {
  interface SessionOptions {
    port?: number;
    retries?: number;
    timeout?: number;
    transport?: string;
    version?: number;
  }
  interface Varbind {
    oid: string;
    value: unknown;
    type?: number;
  }
  interface Session {
    get(oids: string[], callback: (error: Error | null, varbinds: Varbind[]) => void): void;
    subtree(
      oid: string,
      maxRepetitions: number,
      feedCb: (varbinds: Varbind[]) => boolean | void,
      doneCb: (error: Error | null) => void,
    ): void;
    close(): void;
    on(event: string, listener: (...args: any[]) => void): this;
  }
  interface MibRequest {
    instanceNode: { value: unknown };
    done(error?: unknown): void;
  }
  interface ScalarProvider {
    name: string;
    type: number;
    oid: string;
    scalarType: number;
    maxAccess: number;
    handler?: (request: MibRequest) => void;
  }
  interface TableColumn {
    number: number;
    name: string;
    type: number;
    maxAccess?: number;
  }
  interface TableProvider {
    name: string;
    type: number;
    oid: string;
    maxAccess?: number;
    tableColumns: TableColumn[];
    tableIndex?: { columnName: string; foreign?: string }[];
    handler?: (request: MibRequest) => void;
  }
  interface Mib {
    registerProvider(provider: ScalarProvider | TableProvider): void;
    setScalarValue(name: string, value: unknown): void;
    addTableRow(name: string, row: unknown[]): void;
  }
  interface AgentOptions {
    port?: number;
    address?: string | null;
    transport?: string;
    disableAuthorization?: boolean;
  }
  interface AgentSocket {
    address(): { port: number };
    once(event: string, listener: (...args: any[]) => void): unknown;
  }
  interface Agent {
    getMib(): Mib;
    close(callback?: (socket: unknown) => void): void;
    listener: { sockets: Record<string, AgentSocket> };
  }
  const snmp: {
    Version2c: number;
    SecurityLevel: { noAuthNoPriv: number; authNoPriv: number; authPriv: number; [key: string]: unknown };
    AuthProtocols: Record<string, number>;
    PrivProtocols: Record<string, number>;
    createSession(target: string, community: string, options?: SessionOptions): Session;
    createV3Session(target: string, user: Record<string, unknown>, options?: SessionOptions): Session;
    createAgent(options: AgentOptions, callback: (error?: Error | null, data?: unknown) => void): Agent;
    MibProviderType: { Scalar: number; Table: number; [key: string]: unknown };
    ObjectType: { OctetString: number; OID: number; Integer: number; TimeTicks: number; [key: string]: unknown };
    MaxAccess: Record<string, number>;
    isVarbindError(varbind: Varbind): boolean;
  };
  export default snmp;
}
