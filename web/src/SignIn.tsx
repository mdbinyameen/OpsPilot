import { useState } from "react";
import { Activity } from "lucide-react";
import { message, request } from "./api";
import { Feedback } from "./common";

export function SignIn({ sso, done }: { sso: boolean; done: () => void }) {
  const [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const token = new FormData(e.currentTarget).get("token");
    setBusy(true);
    setError("");
    try {
      await request("/auth/token", { token });
      done();
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  }
  return (
    <main className="signin">
      <div className="brand">
        <Activity size={31} />
        OpsPilot
      </div>
      <h1>Sign in</h1>
      {sso && <a href="/auth/login">Continue with single sign-on</a>}
      <form onSubmit={submit}>
        <label>
          Access token
          <input
            name="token"
            type="password"
            autoComplete="current-password"
            required
          />
        </label>
        <button disabled={busy}>Sign in with token</button>
      </form>
      {error && <Feedback error={error} />}
    </main>
  );
}
