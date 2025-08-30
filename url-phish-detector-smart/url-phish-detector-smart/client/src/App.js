import React, { useState } from 'react';
import axios from 'axios';

export default function App(){
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [resp, setResp] = useState(null);
  const [error, setError] = useState(null);
  const [showTips, setShowTips] = useState(false);
const [showHow, setShowHow] = useState(false);

  async function submit(e){
    e && e.preventDefault();
    setError(null); setResp(null);
    if(!url) return setError('Please paste a URL to check');
    setLoading(true);
    try{
      const res = await axios.post('http://localhost:5000/api/check', { url });
      setResp(res.data);
    }catch(err){
      setError(err?.response?.data?.error || err.message);
    }finally{ setLoading(false); }
  }

  function verdictClass(v){
    if(v==='phishing') return 'ph';
    if(v==='suspicious') return 'su';
    return 'le';
  }

  return (
    <div className="container">
      <div className="card">
        <header>
          <div>
            <h1>URL Phish Detector <span style={{color:'#9aa4b2', fontSize:13}}></span></h1>
            <div style={{color:'#8b98a6', fontSize:13}}>Paste a URL below — suspicious parts will be highlighted</div>
          </div>
          
        </header>

        <form onSubmit={submit}>
          <input className="url" value={url} onChange={e=>setUrl(e.target.value)} placeholder="https://example.com/login" />
          <button type="submit" disabled={loading}>{loading ? 'Checking…' : 'Check'}</button>
        </form>

        {error && <div style={{color:'#ff9b9b', marginTop:8}}>{error}</div>}

        <div className="row">
          <div className="left">
            <div className="result card">
              {!resp && <div style={{color:'#9aa4b2'}}>Enter a URL and click Check to see analysis.</div>}
              {resp && resp.features && (
                <div>
                  <div style={{display:'flex', justifyContent:'space-between', alignItems:'center'}}>
                    <div>
                      <div style={{color:'#9aa4b2', fontSize:13}}>Verdict</div>
                      <div className={`verdict ${verdictClass(resp.result.verdict)}`}>{resp.result.verdict.toUpperCase()}</div>
                    </div>
                    <div style={{textAlign:'right'}}>
                      <div style={{color:'#9aa4b2', fontSize:13}}>Score</div>
                      <div style={{fontWeight:1000, fontSize:18}}>{resp.result.score} / 100</div>
                    </div>
                  </div>

                  <hr style={{border:'none', height:1, background:'rgba(255,255,255,0.03)', margin:'12px 0'}}/>

                  <div style={{marginBottom:20  }}>
                    <div style={{color:'#9aa4b2', fontSize:13}}>Highlighted URL</div>
                    <div style={{marginTop:6, wordBreak:'break-all', lineHeight:1.6}} dangerouslySetInnerHTML={{__html: resp.features.highlighted}} />
                  </div>

                  <div style={{display:'flex', gap:17, marginTop:5}}>
                    <div style={{flex:1}}>
                      <h4 style={{margin:'10px 0'}}>Triggers</h4>
                      <ul className="triggers" style={{color:'#9aa4b2', paddingLeft:16}}>
                        {resp.result.triggers.length ? resp.result.triggers.map((t,i)=>(
                          <li key={i}>+{t.points} — {t.reason}</li>
                        )) : <li>None</li>}
                      </ul>
                    </div>
                    <div style={{flex:1}}>
                      <h4 style={{margin:'3px 0'}}>Extracted features</h4>
                      <ul style={{color:'#9aa4b2', paddingLeft:16}}>
                        <li><strong>Hostname:</strong> {resp.features.hostname}</li>
                        <li><strong>Registrable:</strong> {resp.features.registrable}</li>
                        <li><strong>Subdomain:</strong> {resp.features.subdomain || '—'}</li>
                        <li><strong>Entropy:</strong> {resp.features.hostEntropy}</li>
                        <li><strong>Punycode:</strong> {String(resp.features.hasPuny)}</li>
                        <li><strong>Lookalike brand:</strong> {resp.features.lookalike || '—'}</li>
                        <li><strong>Brand in subdomain:</strong> {resp.features.brandInSub || '—'}</li>
                      </ul>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="right">
  <div className="card" style={{ padding: 12 }}>
    <h4 style={{ margin: 0 }}>Quick manual checks</h4>
    <button
      onClick={() => setShowTips(!showTips)}
      style={{
        marginTop: 8,
        padding: "6px 12px",
        borderRadius: 8,
        border: "none",
        background: "#2563eb",
        color: "white",
        cursor: "pointer",
      }}
    >
      {showTips ? "Hide" : "Show"} Manual Tips
    </button>
    {showTips && (
      <ul className="tips" style={{ marginTop: 8 }}>
        <li>
          Check for <strong>HTTPS</strong> (secure padlock).
        </li>
        <li>
          Don't trust too many subdomains (e.g.{" "}
          <em>mybank.com.login-redirect.net</em>).
        </li>
        <li>
          Look for misspelled brands (g00gle, facebok) or odd characters.
        </li>
        <li>
          Avoid shortened links (bit.ly, t.co) unless you expand them first.
        </li>
        <li>
          Check domain spelled exactly: the real domain is the registrable
          domain (e.g., <em>example.com</em>).
        </li>
      </ul>
    )}
  </div>

  <div style={{ height: 12 }} />

  <div className="card" style={{ padding: 12 }}>
    <h4 style={{ margin: 0 }}>How this detector works</h4>
    <button
      onClick={() => setShowHow(!showHow)}
      style={{
        marginTop: 8,
        padding: "6px 12px",
        borderRadius: 8,
        border: "none",
        background: "#16a34a",
        color: "white",
        cursor: "pointer",
      }}
    >
      {showHow ? "Hide" : "Show"} Explanation
    </button>
    {showHow && (
      <div
        style={{
          color: "#9aa4b2",
          marginTop: 8,
          fontSize: 13,
          lineHeight: 1.5,
        }}
      >
        It combines heuristics: deceptive-subdomain detection, typo/homoglyph
        normalization, entropy checks, suspicious path tokens and punycode
        detection. It's conservative but can be tuned in the server detector.
      </div>
    )}
  </div>
</div>
        </div>

      </div>
    </div>
  );
}
