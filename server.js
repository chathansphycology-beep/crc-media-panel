require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcryptjs");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const root = __dirname;
const dataDir = path.join(root, "data");
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(path.join(root, "public", "uploads"), { recursive: true });
const db = new sqlite3.Database(path.join(dataDir, "crc-media.sqlite"));
const upload = multer({
  storage: multer.diskStorage({
    destination: path.join(root, "public", "uploads"),
    filename: (_, file, cb) => cb(null, Date.now() + "-" + crypto.randomBytes(5).toString("hex") + path.extname(file.originalname).slice(0, 10))
  }),
  limits: { fileSize: 4 * 1024 * 1024 },
  fileFilter: (_, f, cb) => cb(null, /^image\\/(png|jpeg|webp)$/.test(f.mimetype))
});
const run = (sql, params=[]) => new Promise((resolve,reject)=>db.run(sql,params,function(e){e?reject(e):resolve(this)}));
const get = (sql, params=[]) => new Promise((resolve,reject)=>db.get(sql,params,(e,r)=>e?reject(e):resolve(r)));
const all = (sql, params=[]) => new Promise((resolve,reject)=>db.all(sql,params,(e,r)=>e?reject(e):resolve(r)));
const safeUser = u => ({id:u.id, username:u.username, role:u.role, wallet:Number(u.wallet||0), blocked:!!u.blocked});
const auth = async (req,res,next) => { if(!req.session.uid) return res.status(401).json({error:"Please log in"}); req.user=await get("SELECT * FROM users WHERE id=?",[req.session.uid]); if(!req.user) return res.status(401).json({error:"Session expired"}); if(req.user.blocked && req.user.role!=="admin") return res.status(403).json({error:"Account blocked"}); next(); };
const admin = (req,res,next) => req.user?.role==="admin" ? next() : res.status(403).json({error:"Admin only"});
const asyncRoute = fn => (req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);

db.serialize(()=>{
 db.run("PRAGMA journal_mode=WAL");
 db.run(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE, email TEXT UNIQUE COLLATE NOCASE, password TEXT NOT NULL, role TEXT DEFAULT 'user', wallet REAL DEFAULT 0, blocked INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP)`);
 db.run(`CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY, category TEXT, name TEXT, description TEXT, price REAL, min_qty INTEGER DEFAULT 1, max_qty INTEGER DEFAULT 10000, active INTEGER DEFAULT 1)`);
 db.run(`CREATE TABLE IF NOT EXISTS deposits(id INTEGER PRIMARY KEY, user_id INTEGER, payer TEXT, amount REAL, utr TEXT UNIQUE, screenshot TEXT, status TEXT DEFAULT 'pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT)`);
 db.run(`CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user_id INTEGER, service_id INTEGER, service_name TEXT, target TEXT, quantity INTEGER, amount REAL, status TEXT DEFAULT 'pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP)`);
 db.run(`CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, user_id INTEGER, type TEXT, amount REAL, note TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)`);
 db.run(`CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT)`);
 db.run(`CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, admin_id INTEGER, action TEXT, detail TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)`);
 db.get("SELECT COUNT(*) n FROM services",(e,r)=>{if(!e && r.n===0) db.run("INSERT INTO services(category,name,description,price,min_qty,max_qty) VALUES (?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?)",["Instagram","Profile audit","Profile review and improvement checklist",49,1,1,"YouTube","Channel setup review","Channel branding and setup guidance",99,1,1,"Telegram","Community setup review","Telegram community setup guidance",79,1,1]);});
});
app.use(express.json({limit:"1mb"}));
app.use(express.urlencoded({extended:true}));
app.use(session({store:new SQLiteStore({db:"sessions.sqlite",dir:dataDir}),secret:process.env.SESSION_SECRET||"dev-only-change-this-secret",resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:7*24*60*60*1000}}));
app.use(express.static(path.join(root,"public")));
app.get("/api/health",(_,res)=>res.json({ok:true}));
app.post("/api/register",asyncRoute(async(req,res)=>{
 const {username,email,password}=req.body||{};
 if(!/^[a-zA-Z0-9_]{3,24}$/.test(username||"") || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email||"") || (password||"").length<8) return res.status(400).json({error:"Enter a valid username, email and password (8+ characters)."});
 const hash=await bcrypt.hash(password,12);
 try {const x=await run("INSERT INTO users(username,email,password) VALUES(?,?,?)",[username,email,hash]); req.session.uid=x.lastID; res.json({user:safeUser(await get("SELECT * FROM users WHERE id=?",[x.lastID]))});}
 catch(e){res.status(409).json({error:"Username or email already exists"});}
}));
app.post("/api/login",asyncRoute(async(req,res)=>{
 const u=await get("SELECT * FROM users WHERE username=? COLLATE NOCASE",[req.body.username||""]);
 if(!u || !(await bcrypt.compare(req.body.password||"",u.password))) return res.status(401).json({error:"Incorrect username or password"});
 if(u.blocked && u.role!=="admin") return res.status(403).json({error:"Account blocked"});
 req.session.uid=u.id; res.json({user:safeUser(u)});
}));
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",auth,(req,res)=>res.json({user:safeUser(req.user)}));
app.get("/api/services",auth,asyncRoute(async(req,res)=>res.json({services:await all("SELECT * FROM services WHERE active=1 ORDER BY category,name")})));
app.get("/api/dashboard",auth,asyncRoute(async(req,res)=>{
 const [orders,deposits,ledger]=await Promise.all([all("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 30",[req.user.id]),all("SELECT id,payer,amount,utr,status,created_at FROM deposits WHERE user_id=? ORDER BY id DESC LIMIT 30",[req.user.id]),all("SELECT * FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 30",[req.user.id])]);
 res.json({user:safeUser(req.user),orders,deposits,ledger,settings:{upi_id:(await get("SELECT value FROM settings WHERE key='upi_id'"))?.value||"",qr_url:(await get("SELECT value FROM settings WHERE key='qr_url'"))?.value||""}});
}));
app.post("/api/deposits",auth,upload.single("screenshot"),asyncRoute(async(req,res)=>{
 const amount=Number(req.body.amount), utr=String(req.body.utr||"").trim(), payer=String(req.body.payer||"").trim();
 if(!(amount>=10 && amount<=100000) || !utr || !payer) return res.status(400).json({error:"Enter payer name, valid amount and UTR."});
 const screenshot=req.file?"/uploads/"+req.file.filename:null;
 try {await run("INSERT INTO deposits(user_id,payer,amount,utr,screenshot) VALUES(?,?,?,?,?)",[req.user.id,payer,amount,utr,screenshot]);res.json({ok:true});}
 catch(e){res.status(409).json({error:"This UTR was already submitted"});}
}));
app.post("/api/orders",auth,asyncRoute(async(req,res)=>{
 const service=await get("SELECT * FROM services WHERE id=? AND active=1",[Number(req.body.service_id)]);
 const quantity=Number(req.body.quantity), target=String(req.body.target||"").trim();
 if(!service || !Number.isInteger(quantity) || quantity<service.min_qty || quantity>service.max_qty || !/^https?:\\/\\//i.test(target)) return res.status(400).json({error:"Check service, quantity and target URL."});
 const amount=Number((service.price*quantity).toFixed(2));
 await new Promise((resolve,reject)=>db.serialize(()=>{
  db.run("BEGIN IMMEDIATE");
  db.run("UPDATE users SET wallet=wallet-? WHERE id=? AND wallet>=?",[amount,req.user.id,amount],function(e){
   if(e||this.changes!==1){db.run("ROLLBACK");return reject(e||new Error("Insufficient wallet balance"));}
   db.run("INSERT INTO orders(user_id,service_id,service_name,target,quantity,amount) VALUES(?,?,?,?,?,?)",[req.user.id,service.id,service.name,target,quantity,amount],function(err){
    if(err){db.run("ROLLBACK");return reject(err);}
    db.run("INSERT INTO ledger(user_id,type,amount,note) VALUES(?,?,?,?)",[req.user.id,"order",-amount,"Order #"+this.lastID],err2=>{if(err2){db.run("ROLLBACK");reject(err2)}else db.run("COMMIT",e3=>e3?reject(e3):resolve());});
   });
  });
 }));
 res.json({ok:true});
}));
app.get("/api/admin/overview",auth,admin,asyncRoute(async(req,res)=>{
 const [users,orders,deposits,services,audit]=await Promise.all([all("SELECT id,username,email,wallet,blocked,created_at FROM users ORDER BY id DESC"),all("SELECT o.*,u.username FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC LIMIT 200"),all("SELECT d.*,u.username FROM deposits d JOIN users u ON u.id=d.user_id ORDER BY d.id DESC LIMIT 200"),all("SELECT * FROM services ORDER BY id DESC"),all("SELECT * FROM audit ORDER BY id DESC LIMIT 50")]);
 res.json({users,orders,deposits,services,audit,settings:{upi_id:(await get("SELECT value FROM settings WHERE key='upi_id'"))?.value||"",qr_url:(await get("SELECT value FROM settings WHERE key='qr_url'"))?.value||""}});
}));
app.post("/api/admin/services",auth,admin,asyncRoute(async(req,res)=>{
 const {id,category,name,description,price,min_qty,max_qty,active}=req.body;
 if(!category||!name||!(Number(price)>=0)) return res.status(400).json({error:"Category, name and valid price required"});
 if(id) await run("UPDATE services SET category=?,name=?,description=?,price=?,min_qty=?,max_qty=?,active=? WHERE id=?",[category,name,description||"",Number(price),Number(min_qty)||1,Number(max_qty)||10000,active?1:0,Number(id)]);
 else await run("INSERT INTO services(category,name,description,price,min_qty,max_qty,active) VALUES(?,?,?,?,?,?,?)",[category,name,description||"",Number(price),Number(min_qty)||1,Number(max_qty)||10000,active===false?0:1]);
 await run("INSERT INTO audit(admin_id,action,detail) VALUES(?,?,?)",[req.user.id,"service_save",name]);res.json({ok:true});
}));
app.delete("/api/admin/services/:id",auth,admin,asyncRoute(async(req,res)=>{await run("DELETE FROM services WHERE id=?",[req.params.id]);res.json({ok:true});}));
app.post("/api/admin/deposits/:id",auth,admin,asyncRoute(async(req,res)=>{
 const status=req.body.status;
 if(!["approved","rejected"].includes(status)) return res.status(400).json({error:"Invalid status"});
 await new Promise((resolve,reject)=>db.serialize(()=>{
  db.run("BEGIN IMMEDIATE");
  db.get("SELECT * FROM deposits WHERE id=?",[req.params.id],(e,d)=>{
   if(e||!d||d.status!=="pending"){db.run("ROLLBACK");return reject(e||new Error("Deposit is not pending"));}
   db.run("UPDATE deposits SET status=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?",[status,d.id],err=>{
    if(err){db.run("ROLLBACK");return reject(err);}
    if(status==="approved") db.run("UPDATE users SET wallet=wallet+? WHERE id=?",[d.amount,d.user_id],err2=>{
     if(err2){db.run("ROLLBACK");return reject(err2);}
     db.run("INSERT INTO ledger(user_id,type,amount,note) VALUES(?,?,?,?)",[d.user_id,"deposit",d.amount,"Deposit #"+d.id],err3=>{if(err3){db.run("ROLLBACK");reject(err3)}else db.run("COMMIT",e4=>e4?reject(e4):resolve());});
    }); else db.run("COMMIT",e2=>e2?reject(e2):resolve());
   });
  });
 }));
 await run("INSERT INTO audit(admin_id,action,detail) VALUES(?,?,?)",[req.user.id,"deposit_"+status,"Deposit #"+req.params.id]);res.json({ok:true});
}));
app.post("/api/admin/orders/:id",auth,admin,asyncRoute(async(req,res)=>{
 const status=String(req.body.status||"");
 if(!["pending","processing","completed","cancelled"].includes(status)) return res.status(400).json({error:"Invalid status"});
 const order=await get("SELECT * FROM orders WHERE id=?",[req.params.id]);if(!order)return res.status(404).json({error:"Order not found"});
 if(order.status==="cancelled" && status!=="cancelled") return res.status(400).json({error:"Cancelled order cannot be reopened"});
 if(status==="cancelled" && order.status!=="cancelled"){
  await run("UPDATE users SET wallet=wallet+? WHERE id=?",[order.amount,order.user_id]);
  await run("INSERT INTO ledger(user_id,type,amount,note) VALUES(?,?,?,?)",[order.user_id,"refund",order.amount,"Refund order #"+order.id]);
 }
 await run("UPDATE orders SET status=? WHERE id=?",[status,order.id]);res.json({ok:true});
}));
app.post("/api/admin/users/:id",auth,admin,asyncRoute(async(req,res)=>{
 const blocked=req.body.blocked?1:0;await run("UPDATE users SET blocked=? WHERE id=? AND role!='admin'",[blocked,req.params.id]);res.json({ok:true});
}));
app.post("/api/admin/wallet/:id",auth,admin,asyncRoute(async(req,res)=>{
 const amount=Number(req.body.amount),note=String(req.body.note||"Admin adjustment");
 if(!Number.isFinite(amount)||amount===0||Math.abs(amount)>100000)return res.status(400).json({error:"Enter a valid adjustment"});
 const u=await get("SELECT wallet FROM users WHERE id=?",[req.params.id]);if(!u)return res.status(404).json({error:"User not found"});
 if(u.wallet+amount<0)return res.status(400).json({error:"Wallet cannot become negative"});
 await run("UPDATE users SET wallet=wallet+? WHERE id=?",[amount,req.params.id]);
 await run("INSERT INTO ledger(user_id,type,amount,note) VALUES(?,?,?,?)",[req.params.id,"admin_adjustment",amount,note]);res.json({ok:true});
}));
app.post("/api/admin/settings",auth,admin,asyncRoute(async(req,res)=>{
 for(const k of ["upi_id","qr_url"]) await run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[k,String(req.body[k]||"")]);
 res.json({ok:true});
}));
app.use((err,req,res,next)=>{console.error(err);res.status(400).json({error:err.message||"Request failed"});});
async function boot(){
 const username=process.env.ADMIN_USERNAME||"admin", password=process.env.ADMIN_PASSWORD;
 if(!password){console.error("Set ADMIN_PASSWORD in .env before first launch.");}
 else {
  const existing=await get("SELECT id FROM users WHERE role='admin' LIMIT 1");
  if(!existing){const hash=await bcrypt.hash(password,12);await run("INSERT INTO users(username,email,password,role) VALUES(?,?,?,'admin')",[username,username+"@local.invalid",hash]);}
 }
 const port=Number(process.env.PORT)||3000;app.listen(port,()=>console.log("CRC MEDIA running on port "+port));
}
boot().catch(e=>{console.error(e);process.exit(1);});
