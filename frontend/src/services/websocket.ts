type MessageCallback = (data: any) => void;

class WebSocketService {
  private socket: WebSocket | null = null;
  private listeners: MessageCallback[] = [];
  private reconnectAttempts = 0;
  private maxReconnectAttempts = 5;

  public connect(url?: string) {
    if (this.socket?.readyState === WebSocket.OPEN) return;

    const host = typeof window !== 'undefined' && window.location.hostname ? window.location.hostname : '127.0.0.1';
    const targetUrl = url || `ws://${host}:8000/websockets/live`;

    try {
      this.socket = new WebSocket(targetUrl);

      this.socket.onopen = () => {
        console.log('[AEGIS WS] Connected to Real-time SOC Alert Feed.');
        this.reconnectAttempts = 0;
      };

      this.socket.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          this.listeners.forEach((cb) => cb(data));
        } catch (e) {
          // If raw text like pong
          if (event.data !== 'pong') {
            console.log('[AEGIS WS] Raw broadcast:', event.data);
          }
        }
      };

      this.socket.onclose = () => {
        console.log('[AEGIS WS] Connection closed.');
        this.attemptReconnect(url);
      };

      this.socket.onerror = (err) => {
        console.error('[AEGIS WS] Error:', err);
      };
    } catch (err) {
      console.error('[AEGIS WS] Connection failure:', err);
    }
  }

  private attemptReconnect(url: string) {
    if (this.reconnectAttempts < this.maxReconnectAttempts) {
      this.reconnectAttempts++;
      setTimeout(() => this.connect(url), 2000 * this.reconnectAttempts);
    }
  }

  public subscribe(callback: MessageCallback) {
    this.listeners.push(callback);
    return () => {
      this.listeners = this.listeners.filter((cb) => cb !== callback);
    };
  }

  public sendPing() {
    if (this.socket?.readyState === WebSocket.OPEN) {
      this.socket.send('ping');
    }
  }

  public disconnect() {
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
  }
}

export const wsService = new WebSocketService();
