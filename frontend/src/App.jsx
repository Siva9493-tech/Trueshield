import React, { useState } from "react";
import { ShieldCheck, Link as LinkIcon, MessageSquareText, Mail, Upload, FileSearch, AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import { scanText, scanUrl, scanFile } from "./services/api";

export default function App() {
  const [tab, setTab] = useState("sms");
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function run(fn) {
    setBusy(true); setError(""); setResult(null);
    try { setResult(await fn()); } catch (e) { setError(e.response?.data?.error || (e.code === "ECONNABORTED" ? "The scan took too long. Try a smaller file." : "Could not connect to the backend. Check that it is running on port 5000.")); }
    finally { setBusy(false); }
  }
  const verdictClass = result?.verdict?.toLowerCase();
  return <main className="shell">
    <header className="top"><div className="brand"><div className="logo"><ShieldCheck size={27}/></div><div><h1>TrueShield <span>Intelligence</span></h1><p>AI-assisted cyber threat screening prototype</p></div></div><div className="live"><i/> SCANNER READY</div></header>
    <section className="hero"><div><div className="eyebrow">CYBER SECURITY • THREAT ANALYSIS</div><h2>Stay one step ahead<br/><em>of digital threats.</em></h2><p>Scan messages, URLs and files for common phishing and suspicious indicators.</p></div><div className="hero-icon"><ShieldCheck size={105}/></div></section>
    <section className="workspace">
      <nav className="tabs">
        <button className={tab==="sms"?"active":""} onClick={()=>{setTab("sms");setResult(null)}}><MessageSquareText/> SMS</button>
        <button className={tab==="email"?"active":""} onClick={()=>{setTab("email");setResult(null)}}><Mail/> Email</button>
        <button className={tab==="url"?"active":""} onClick={()=>{setTab("url");setResult(null)}}><LinkIcon/> URL</button>
        <button className={tab==="file"?"active":""} onClick={()=>{setTab("file");setResult(null)}}><Upload/> Files</button>
      </nav>
      <div className="panel">
        {tab==="sms" || tab==="email" ? <>
          <h3>{tab==="sms"?"SMS threat detection":"Email threat detection"}</h3><p className="muted">Paste the message content below. Do not paste real passwords, OTPs or private information.</p>
          <textarea value={text} onChange={e=>setText(e.target.value)} placeholder={tab==="sms"?"Example: Your bank account is blocked. Share OTP to reactivate...":"Paste email sender details, subject and body..."}/>
          <button className="primary" disabled={busy||!text.trim()} onClick={()=>run(()=>scanText(text,tab))}>{busy?"Analyzing...":"Analyze message"}</button>
        </>:tab==="url"?<>
          <h3>Website / URL inspection</h3><p className="muted">Paste a link to check basic structural risk indicators. Do not open unknown links.</p>
          <input value={url} onChange={e=>setUrl(e.target.value)} placeholder="https://example.com"/>
          <button className="primary" disabled={busy||!url.trim()} onClick={()=>run(()=>scanUrl(url))}>{busy?"Checking...":"Scan URL"}</button>
        </>:<>
          <h3>File threat screening</h3><p className="muted">Supported: TXT, PDF, DOCX, JPG, JPEG, PNG, WEBP and APK. Maximum 10 MB.</p>
          <label className="drop"><FileSearch size={34}/><b>{file?file.name:"Choose a file to scan"}</b><span>Files are processed in memory by this prototype.</span><input type="file" accept=".txt,.pdf,.docx,.jpg,.jpeg,.png,.webp,.apk" onChange={e=>setFile(e.target.files?.[0]||null)}/></label>
          <button className="primary" disabled={busy||!file} onClick={()=>run(()=>scanFile(file))}>{busy?"Scanning file...":"Scan file"}</button>
        </>}
        {error&&<div className="error">{error}</div>}
        {result&&<Result result={result} verdictClass={verdictClass}/>}
      </div>
    </section>
    <footer><b>TrueShield Intelligence</b><span>Prototype • Use a trusted security product for real-world protection.</span></footer>
  </main>;
}
function Result({result,verdictClass}) {
  const Icon = verdictClass==="safe"?CheckCircle2:verdictClass==="unsafe"?ShieldAlert:AlertTriangle;
  return <section className={`result ${verdictClass}`}>
    <div className="result-head"><div className="verdict-icon"><Icon size={25}/></div><div><small>SCAN RESULT</small><h3>{result.verdict}</h3></div><strong>{result.riskScore ?? 0}<small>/100</small></strong></div>
    <div className="meter"><span style={{width:`${result.riskScore??0}%`}}/></div>
    <h4>Findings</h4><ul>{(result.reasons||[]).map((r,i)=><li key={i}>{r}</li>)}</ul>
    {result.urlsFound?.length>0&&<p className="extra"><b>URLs found:</b> {result.urlsFound.join(", ")}</p>}
    {result.extractedTextPreview&&<details><summary>Extracted image text</summary><p>{result.extractedTextPreview}</p></details>}
    {result.disclaimer&&<p className="disclaimer">{result.disclaimer}</p>}
  </section>;
}