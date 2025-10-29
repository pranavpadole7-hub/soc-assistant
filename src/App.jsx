
import React, {useState, useEffect} from 'react';
import Chat from './Chat';
import "./index.css";
export default function App(){
  const [messages, setMessages] = useState([]);
  const [token, setToken] = useState(localStorage.getItem('token')||'');
  useEffect(()=>{ if(token){ fetch('/api/messages',{headers:{'Authorization':'Bearer '+token}}).then(r=>r.json()).then(j=>setMessages(j.messages||[])).catch(()=>{}); } },[token]);
  const onSend=async(text)=>{ if(!token){alert('Login required');return;} await fetch('/api/messages',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},body:JSON.stringify({sender:'you',content:text})}); setMessages(prev=>[...prev,{from:'you',text}]);};
  const handleFile=async(file)=>{ const reader=new FileReader(); reader.onload=async(e)=>{ const lines=e.target.result.split('\n').map(l=>l.trim()).filter(Boolean); if(!token){alert('Login required');return;} await fetch('/api/logs',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},body:JSON.stringify({logs:lines})}); setMessages(prev=>[...prev,...lines.map(l=>({from:'log',text:l}))]); }; reader.readAsText(file); };
  const login=async(u,p)=>{ const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})}); const j=await r.json(); if(j.token){localStorage.setItem('token',j.token); setToken(j.token); alert('Logged in');} else alert('Login failed'); };
  const register=async(u,p)=>{ const r=await fetch('/api/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})}); if(r.status===201) alert('Registered'); else alert('Register failed'); };
  return (<div className="app"><div style={{display:'flex',justifyContent:'space-between',marginBottom:12}}><div><strong>SOC Assistant</strong></div><div style={{display:'flex',gap:8}}><Login login={login} register={register} /><input type="file" onChange={e=>e.target.files[0] && handleFile(e.target.files[0])} /></div></div><Chat messages={messages} onSend={onSend} /><div className="footer small">Auth + logs + persistence</div></div>);
}
function Login({login,register}){ const [u,setU]=useState(''); const [p,setP]=useState(''); return (<div style={{display:'flex',gap:6}}><input placeholder="user" value={u} onChange={e=>setU(e.target.value)} /><input placeholder="pass" type="password" value={p} onChange={e=>setP(e.target.value)} /><button className="btn" onClick={()=>login(u,p)}>Login</button><button className="btn" onClick={()=>register(u,p)}>Register</button></div>); }
