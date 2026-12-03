// One native status stream per connection. Refresh retries listener installation
// before polling, and detaching fences late events and replies from this stream.
export class LocalStoreStatusFeed {
  private unlisten: (() => void) | null = null;
  private closed = false;
  private registration: object | null = null;
  reading = false;

  get listening(): boolean { return this.unlisten !== null; }

  private readonly subscribe: (receive: (value: unknown) => void) => Promise<() => void>;
  private readonly poll: () => Promise<unknown>;
  private readonly receive: (value: unknown) => void;

  constructor(
    subscribe: (receive: (value: unknown) => void) => Promise<() => void>,
    poll: () => Promise<unknown>,
    receive: (value: unknown) => void,
  ) {
    this.subscribe = subscribe;
    this.poll = poll;
    this.receive = receive;
  }

  async refresh(): Promise<void> {
    if (this.closed || this.reading) return;
    this.reading = true;
    try {
      if (!this.unlisten) {
        const registration = {};
        this.registration = registration;
        const stop = await this.subscribe(value => {
          if (!this.closed && this.registration === registration) this.receive(value);
        });
        if (this.closed) { stop(); return; }
        this.unlisten = stop;
      }
      const status = await this.poll();
      if (!this.closed) this.receive(status);
    } finally {
      if (!this.unlisten) this.registration = null;
      this.reading = false;
    }
  }

  close(): void {
    this.closed = true;
    this.unlisten?.();
    this.unlisten = null;
  }
}

export const localStatusUnavailable = 'Status is unavailable. Refresh the status before continuing.';
