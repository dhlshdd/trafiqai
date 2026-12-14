import net from "node:net";
import tls from "node:tls";

export function isSmtpConfigured() {
  return !!(process.env.SMTP_HOST && process.env.SMTP_FROM);
}

function readSmtpReply(socket) {
  return new Promise((resolve, reject) => {
    let buffer = "";
    const onData = (chunk) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      // Multi-line SMTP replies have '-' after code; final line has space
      for (let i = lines.length - 2; i >= 0; i--) {
        if (/^\d{3}\s/.test(lines[i])) {
          cleanup();
          resolve(buffer);
          return;
        }
      }
    };
    const onErr = (err) => { cleanup(); reject(err); };
    const cleanup = () => {
      socket.off("data", onData);
      socket.off("error", onErr);
    };
    socket.on("data", onData);
    socket.on("error", onErr);
  });
}

async function sendCmd(socket, cmd, expectedPrefix) {
  if (cmd !== null) socket.write(`${cmd}\r\n`);
  const reply = await readSmtpReply(socket);
  const code = reply.slice(0, 3);
  if (expectedPrefix && !code.startsWith(expectedPrefix)) {
    throw new Error(`SMTP error on "${cmd || "GREETING"}": ${reply.trim()}`);
  }
  return reply;
}

/** Zero-dependency SMTP client supporting SSL (465), STARTTLS (587), or plain relay (25). */
export async function sendSmtpEmail({ to, subject, text }) {
  if (!isSmtpConfigured()) {
    return { sent: false, reason: "SMTP not configured" };
  }
  const host = process.env.SMTP_HOST;
  const port = Number(process.env.SMTP_PORT || 587);
  const user = process.env.SMTP_USER || "";
  const pass = process.env.SMTP_PASS || "";
  const from = process.env.SMTP_FROM;
  const secure = port === 465 || process.env.SMTP_SECURE === "true";

  let socket = secure
    ? tls.connect({ host, port, servername: host })
    : net.connect({ host, port });

  socket.setTimeout(8000, () => socket.destroy(new Error("SMTP connection timeout")));

  try {
    await sendCmd(socket, null, "220");
    await sendCmd(socket, `EHLO trafiq-ai.local`, "250");

    if (!secure && port === 587) {
      await sendCmd(socket, "STARTTLS", "220");
      socket = tls.connect({ socket, servername: host });
      await sendCmd(socket, `EHLO trafiq-ai.local`, "250");
    }

    if (user && pass) {
      await sendCmd(socket, "AUTH LOGIN", "334");
      await sendCmd(socket, Buffer.from(user).toString("base64"), "334");
      await sendCmd(socket, Buffer.from(pass).toString("base64"), "235");
    }

    await sendCmd(socket, `MAIL FROM:<${from}>`, "250");
    await sendCmd(socket, `RCPT TO:<${to}>`, "250");
    await sendCmd(socket, "DATA", "354");

    const message = [
      `From: trafiQ Ai Security <${from}>`,
      `To: <${to}>`,
      `Subject: ${subject}`,
      `Date: ${new Date().toUTCString()}`,
      `Content-Type: text/plain; charset=utf-8`,
      "",
      text.replace(/^\./gm, ".."),
      ".",
    ].join("\r\n");

    await sendCmd(socket, message, "250");
    await sendCmd(socket, "QUIT", "221").catch(() => {});
    return { sent: true };
  } finally {
    try { socket.end(); } catch {}
  }
}
