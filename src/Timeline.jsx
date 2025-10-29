import React, { useEffect, useState } from "react";
import axios from "axios";

export default function Timeline(){
  const [anoms, setAnoms] = useState([]);
  useEffect(()=>{
    axios.get("http://localhost:8000/anomaly/top")
      .then(r=> setAnoms(r.data.anomalies || []))
      .catch(e=> console.error(e));
  }, []);
  return (
    <div style={{background:'#111827', color:'#fff', padding:16, borderRadius:8}}>
      <h2 style={{fontSize:18}}>Anomaly Timeline</h2>
      <ul>
        {anoms.map((a,i)=>(
          <li key={i} style={{padding:'8px 0', borderBottom:'1px solid #222'}}>
            <div><strong>{a.src_ip}</strong> — {a.description}</div>
            <div style={{fontSize:12, color:'#aaa'}}>Severity: {a.severity} — Score: {a.score.toFixed(3)}</div>
          </li>
        ))}
      </ul>
    </div>
  );
}
