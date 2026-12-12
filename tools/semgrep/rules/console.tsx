export function Examples({ text }: { text: string }) {
  const el = document.createElement("div");
  // ruleid: html-from-strings
  el.innerHTML = text;
  // ok: html-from-strings
  el.textContent = text;
  // ruleid: html-from-strings
  eval(text);
  // ruleid: persistent-browser-storage
  localStorage.setItem("token", text);
  // ok: persistent-browser-storage
  sessionStorage.setItem("qr-return", "#/home");
  // ruleid: html-from-strings
  const raw = <div dangerouslySetInnerHTML={{ __html: text }} />;
  // ruleid: inline-style
  const styled = <p style={{ color: "red" }}>{text}</p>;
  // ok: inline-style
  const classed = <p className="error">{text}</p>;
  return (
    <>
      {raw}
      {styled}
      {classed}
    </>
  );
}
