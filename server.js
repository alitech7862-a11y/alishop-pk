// Alishop.pk — server code (orders + admin panel + customer login)
// Chalane ke liye: npm install, phir npm start
const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = process.env.VERCEL ? "/tmp/data.json" : path.join(__dirname, "data.json");
const SEED = path.join(__dirname, "data.json");

app.use(express.json({ limit: "5mb" }));

function loadDb() {
  try {
    if (!fs.existsSync(DB_FILE)) fs.copyFileSync(SEED, DB_FILE);
    return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  } catch (e) {
    return JSON.parse(fs.readFileSync(SEED, "utf8"));
  }
}
function saveDb() {
  try {
    const tmp = DB_FILE + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, DB_FILE);
    return true;
  } catch (e) { console.error("saveDb error", e.message); return false; }
}
let db = loadDb();
db.orders = db.orders || []; db.customers = db.customers || [];
db.sessions = db.sessions || []; db.products = db.products || [];
db.settings = db.settings || { whatsappNumber: "" };
db.admin = db.admin || { salt: null, hash: null };

const clean = (v, max = 500) => String(v ?? "").trim().slice(0, max);
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString("hex");
function pwOk(pw, salt, hash) {
  if (!salt || !hash) return false;
  const a = Buffer.from(hashPw(pw, salt), "hex"), b = Buffer.from(hash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function makeSession(res) {
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  db.sessions = db.sessions.filter((s) => s.expires > Date.now());
  db.sessions.push({ tokenHash, expires: Date.now() + 30 * 24 * 3600 * 1000 });
  saveDb();
  res.setHeader("Set-Cookie",
    `alishop_admin=${token}; HttpOnly; Path=/; Max-Age=${30 * 24 * 3600}; SameSite=Lax`);
}
function isAdmin(req) {
  const m = (req.headers.cookie || "").match(/alishop_admin=([a-f0-9]+)/);
  if (!m) return false;
  const tokenHash = crypto.createHash("sha256").update(m[1]).digest("hex");
  return db.sessions.some((s) => s.tokenHash === tokenHash && s.expires > Date.now());
}
const requireAdmin = (req, res, next) =>
  isAdmin(req) ? next() : res.status(401).json({ error: "Login karo pehle." });

// ---------- Public API ----------
app.get("/api/site", (req, res) => {
  res.json({
    whatsappNumber: db.settings.whatsappNumber || "",
    products: db.products,
    passwordSet: Boolean(db.admin.hash),
  });
});

// Customer order — server par save hota hai (Cash on Delivery)
app.post("/api/orders", (req, res) => {
  const b = req.body || {};
  const name = clean(b.name, 80), phone = clean(b.phone, 30);
  const city = clean(b.city, 80), address = clean(b.address, 400), note = clean(b.note, 300);
  const lines = Array.isArray(b.lines) ? b.lines.slice(0, 50).map((l) => ({
    // Checkout page item ko {product:{name,price},colour,qty} bhejta hai,
    // seedha {name,price} bhi qabool karo — dono shakal mein order save ho.
    name: clean(l.name || (l.product && l.product.name), 160), colour: clean(l.colour, 60),
    qty: Math.max(1, Math.min(99, Number(l.qty) || 1)),
    price: Math.max(0, Number(l.price != null ? l.price : (l.product && l.product.price)) || 0),
  })).filter((l) => l.name) : [];
  if (name.length < 2 || phone.replace(/\D/g, "").length < 10 || !city || address.length < 8 || !lines.length) {
    return res.status(400).json({ error: "Naam, sahi mobile number, city aur poora address likho." });
  }
  const subtotal = lines.reduce((t, l) => t + l.price * l.qty, 0);
  const delivery = subtotal >= 10000 ? 0 : 250;
  const order = {
    id: Date.now(),
    code: "ALI-" + crypto.randomBytes(2).toString("hex").toUpperCase(),
    name, phone, city, address, note, lines,
    subtotal, delivery, total: subtotal + delivery,
    payment: "Cash on Delivery", status: "new",
    createdAt: new Date().toISOString(),
  };
  db.orders.unshift(order);
  if (!saveDb()) return res.status(500).json({ error: "Order save nahi hua, dobara try karo." });
  res.json({ ok: true, order });
});

// Customer login / sign up
app.post("/api/auth/signup", (req, res) => {
  const name = clean(req.body.name, 80), email = clean(req.body.email, 120).toLowerCase();
  const password = String(req.body.password || "");
  if (name.length < 2 || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || password.length < 6) {
    return res.status(400).json({ error: "Naam, sahi email aur kam se kam 6 harf ka password likho." });
  }
  if (db.customers.some((c) => c.email === email)) {
    return res.status(400).json({ error: "Ye email pehle se hai, Login karo." });
  }
  const salt = crypto.randomBytes(16).toString("hex");
  db.customers.push({ id: Date.now(), name, email, salt, hash: hashPw(password, salt) });
  saveDb();
  res.json({ ok: true, name });
});
app.post("/api/auth/login", (req, res) => {
  const email = clean(req.body.email, 120).toLowerCase();
  const password = String(req.body.password || "");
  const c = db.customers.find((x) => x.email === email);
  if (!c || !pwOk(password, c.salt, c.hash)) {
    return res.status(401).json({ error: "Email ya password ghalat hai." });
  }
  res.json({ ok: true, name: c.name });
});

// ---------- Admin ----------
app.post("/api/admin/login", (req, res) => {
  const password = String(req.body.password || "");
  if (password.length < 4) return res.status(400).json({ error: "Password kam se kam 4 harf ka rakho." });
  if (!db.admin.hash) { // pehli dafa: yehi password admin password ban jayega
    db.admin.salt = crypto.randomBytes(16).toString("hex");
    db.admin.hash = hashPw(password, db.admin.salt);
    saveDb(); makeSession(res);
    return res.json({ ok: true, firstTime: true });
  }
  if (!pwOk(password, db.admin.salt, db.admin.hash)) {
    return res.status(401).json({ error: "Password ghalat hai." });
  }
  makeSession(res);
  res.json({ ok: true });
});
app.post("/api/admin/logout", requireAdmin, (req, res) => {
  res.setHeader("Set-Cookie", "alishop_admin=; HttpOnly; Path=/; Max-Age=0");
  res.json({ ok: true });
});
app.get("/api/admin/data", requireAdmin, (req, res) => {
  res.json({ settings: db.settings, products: db.products, orders: db.orders,
             customers: db.customers.map((c) => ({ name: c.name, email: c.email })) });
});
app.put("/api/admin/site", requireAdmin, (req, res) => {
  db.settings.whatsappNumber = clean((req.body.settings || {}).whatsappNumber, 30);
  if (Array.isArray(req.body.products)) {
    for (const p of req.body.products) {
      const cur = db.products.find((x) => x.id === Number(p.id));
      if (cur) {
        if (clean(p.name, 160)) cur.name = clean(p.name, 160);
        const price = Number(p.price);
        if (price > 0) cur.price = Math.round(price);
      }
    }
  }
  if (!saveDb()) return res.status(500).json({ error: "Save nahi hua." });
  res.json({ ok: true });
});
app.patch("/api/admin/orders/:id", requireAdmin, (req, res) => {
  const order = db.orders.find((o) => o.id === Number(req.params.id));
  if (!order) return res.status(404).json({ error: "Order nahi mila." });
  if (["new", "in_progress", "completed"].includes(req.body.status)) order.status = req.body.status;
  saveDb();
  res.json({ ok: true });
});
app.delete("/api/admin/orders/:id", requireAdmin, (req, res) => {
  db.orders = db.orders.filter((o) => o.id !== Number(req.params.id));
  saveDb();
  res.json({ ok: true });
});

// ---------- Homepage: original design, server se joda hua ----------
const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
let pageCache = null;
function renderPage() {
  const html0 = fs.readFileSync(path.join(__dirname, "views", "index.html"), "utf8");
  let html = html0;
  // Admin ki badli hui price / naam PRODUCTS mein laga do
  for (const p of db.products) {
    const re = new RegExp("(\\{id:" + p.id + ",name:\")[^\"]+(\",kind:\"[^\"]+\"[^}]*?price:)\\d+");
    html = html.replace(re, (m, g1, g2) => g1 + p.name.replace(/"/g, "") + g2 + p.price);
  }
  // Checkout: order server par save karo, phir wahi confirmation dikhao.
  // Item ka naam/price product ke andar hota hai — server ko seedhi shakal
  // mein bhejo, warna server order rok kar neeche error dikha deta tha.
  // Button dabte hi ghayab ho jata hai taake dobara na dabe; sirf order
  // na jaye to wapas aata hai taake banda dobara try kar sake.
  html = html.replace("cart=[];renderBagBtn();openBag(order);", () =>
    "var _btn=document.querySelector('.place-btn');" +
    "if(_btn&&_btn.dataset.placing)return;if(_btn){_btn.dataset.placing='1';_btn.style.display='none';}" +
    "errBox.hidden=true;" +
    "var _payload={name:order.name,phone:order.phone,city:order.city,address:order.address,note:order.note," +
    "lines:order.lines.map(function(l){return{name:l.product.name,colour:l.colour||'',qty:l.qty,price:l.product.price}})};" +
    "fetch('/api/orders',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(_payload)})" +
    ".then(function(r){return r.json()}).then(function(d){" +
    "if(!d.ok)throw new Error(d.error||'Order nahi gaya, dobara try karo.');" +
    "order.orderNo=d.order.code;order.total=d.order.total;order.delivery=d.order.delivery;order.subtotal=d.order.subtotal;" +
    "cart=[];renderBagBtn();openBag(order);" +
    "var _dl=document.getElementById('downloadOrder');if(_dl)_dl.style.display='none';" +
    "var _placed=document.querySelector('.placed');" +
    "if(_placed){var _det=document.createElement('p');" +
    "_det.textContent=order.name+' · '+order.phone+' — '+order.address+', '+order.city+(order.note?' ('+order.note+')':'');" +
    "var _cont=document.getElementById('continueBtn');" +
    "if(_cont)_placed.insertBefore(_det,_cont);else _placed.appendChild(_det);}" +
    "})" +
    ".catch(function(e){if(_btn){delete _btn.dataset.placing;_btn.style.display='';}" +
    "errBox.textContent=e.message;errBox.hidden=false;});");
  html = html.replace("Offline file: your details are not sent or saved.",
    () => "Your account is saved on Alishop.pk.");
  html = html.replace("</body>", () => ADMIN_SCRIPT + "</body>");
  return html;
}
app.get("/", (req, res) => {
  try { res.type("html").send(renderPage()); }
  catch (e) { res.status(500).json({ error: "Page load nahi hua." }); }
});
app.use(express.static(path.join(__dirname, "public"), { index: false }));
app.get("*", (req, res) => res.redirect("/"));
app.use((err, req, res, next) => res.status(500).json({ error: "Server error, dobara try karo." }));

const ADMIN_SCRIPT = `<script>
(function(){
"use strict";
var esc=function(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})};
var pkr=function(n){return "PKR "+Number(n||0).toLocaleString("en-PK")};
/* WhatsApp button — sirf jab admin ne number dala ho */
fetch("/api/site").then(function(r){return r.json()}).then(function(d){
  var num=String(d.whatsappNumber||"").replace(/\\D/g,"");
  if(num.length<10)return;
  if(num.charAt(0)==="0")num="92"+num.slice(1);
  var a=document.createElement("a");
  a.href="https://wa.me/"+num+"?text="+encodeURIComponent("Assalam o Alaikum, mujhe Alishop.pk se order karna hai.");
  a.target="_blank";a.rel="noopener";a.textContent="WhatsApp par Order Karo";
  a.style.cssText="position:fixed;right:14px;bottom:14px;z-index:9998;background:#25D366;color:#fff;font:600 15px system-ui;padding:13px 18px;border-radius:999px;text-decoration:none;box-shadow:0 6px 20px rgba(0,0,0,.25)";
  document.body.appendChild(a);
}).catch(function(){});
/* Admin panel — footer ke Alishop.pk naam par tap */
var logo=document.querySelector(".footer-logo");
if(logo){logo.style.cursor="pointer";logo.title="";logo.addEventListener("click",openAdmin);}
function overlay(html){
  var old=document.getElementById("aliAdmin");if(old)old.remove();
  var d=document.createElement("div");d.id="aliAdmin";
  d.style.cssText="position:fixed;inset:0;z-index:9999;background:rgba(20,18,14,.72);overflow:auto;padding:16px";
  d.innerHTML='<div style="max-width:640px;margin:24px auto;background:#fffdf7;color:#1c1a15;border-radius:16px;padding:20px;font:15px/1.5 system-ui">'+html+"</div>";
  document.body.appendChild(d);return d;
}
var btn="background:#14532d;color:#fff;border:0;border-radius:10px;padding:11px 18px;font:600 15px system-ui;cursor:pointer";
var inp="width:100%;box-sizing:border-box;padding:11px;border:1px solid #ccc;border-radius:10px;font:15px system-ui;margin:4px 0 12px";
function openAdmin(){
  var d=overlay('<h2 style="margin:0 0 6px">Alishop.pk Admin</h2>'+
    '<p style="margin:0 0 12px;color:#555">Pehli dafa jo password likhoge, wahi admin password ban jayega.</p>'+
    '<label>Admin password</label><input id="aaPw" type="password" style="'+inp+'">'+
    '<p id="aaErr" style="color:#b91c1c" hidden></p>'+
    '<button id="aaLogin" style="'+btn+'">Admin Login</button> '+
    '<button id="aaClose" style="'+btn+';background:#e7e2d5;color:#1c1a15">Band Karo</button>');
  d.querySelector("#aaClose").onclick=function(){d.remove()};
  d.querySelector("#aaLogin").onclick=function(){
    fetch("/api/admin/login",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({password:d.querySelector("#aaPw").value})})
    .then(function(r){return r.json()}).then(function(x){
      if(!x.ok){var e=d.querySelector("#aaErr");e.textContent=x.error||"Login nahi hua";e.hidden=false;return;}
      loadPanel();
    }).catch(function(){var e=d.querySelector("#aaErr");e.textContent="Server se rabta nahi hua";e.hidden=false;});
  };
}
function loadPanel(){
  fetch("/api/admin/data").then(function(r){return r.json()}).then(function(d){
    if(d.error){openAdmin();return;}
    var orders=d.orders.map(function(o){
      var items=o.lines.map(function(l){return esc(l.name)+(l.colour?" ("+esc(l.colour)+")":"")+" x"+l.qty+" — "+pkr(l.price*l.qty)}).join("<br>");
      return '<div style="border:1px solid #e3dcc9;border-radius:12px;padding:12px;margin:10px 0">'+
        "<b>"+esc(o.code)+"</b> · "+esc(o.status)+" · "+pkr(o.total)+" COD<br>"+
        esc(o.name)+" · "+esc(o.phone)+"<br>"+esc(o.city)+", "+esc(o.address)+
        (o.note?"<br>Note: "+esc(o.note):"")+"<br>"+items+"<br>"+
        '<button data-done="'+o.id+'" style="'+btn+';padding:7px 12px;margin-top:8px">Complete Karo</button> '+
        '<button data-del="'+o.id+'" style="'+btn+';background:#b91c1c;padding:7px 12px;margin-top:8px">Delete</button></div>';
    }).join("")||"<p>Abhi koi order nahi hai.</p>";
    var prods=d.products.map(function(p,i){
      return '<div style="display:flex;gap:8px;margin:6px 0"><input data-pname="'+i+'" value="'+esc(p.name)+'" style="'+inp+';margin:0;flex:2">'+
        '<input data-pprice="'+i+'" type="number" value="'+p.price+'" style="'+inp+';margin:0;flex:1"></div>';
    }).join("");
    var el=overlay('<button id="aaSave" style="'+btn+';position:sticky;top:0;float:right">Save Karo</button>'+
      '<h2 style="margin:0 0 12px">Alishop.pk Admin Panel</h2>'+
      '<h3>Orders ('+d.orders.length+')</h3>'+orders+
      '<h3 style="margin-top:22px">WhatsApp Number</h3>'+
      '<p style="color:#555;margin:0">Number daloge to website par WhatsApp button aa jayega. Khali rakho to button nahi dikhega.</p>'+
      '<input id="aaWa" placeholder="03xx-xxxxxxx" value="'+esc(d.settings.whatsappNumber||"")+'" style="'+inp+'">'+
      '<h3>Cheezein aur Price</h3>'+prods+
      '<p id="aaMsg" style="color:#14532d" hidden></p>'+
      '<button id="aaClose2" style="'+btn+';background:#e7e2d5;color:#1c1a15">Band Karo</button>');
    el.querySelector("#aaClose2").onclick=function(){el.remove();location.reload();};
    el.querySelectorAll("[data-done]").forEach(function(b){b.onclick=function(){
      fetch("/api/admin/orders/"+b.dataset.done,{method:"PATCH",headers:{"Content-Type":"application/json"},body:JSON.stringify({status:"completed"})}).then(loadPanel);};});
    el.querySelectorAll("[data-del]").forEach(function(b){b.onclick=function(){
      if(confirm("Ye order delete kar doon?"))fetch("/api/admin/orders/"+b.dataset.del,{method:"DELETE"}).then(loadPanel);};});
    el.querySelector("#aaSave").onclick=function(){
      var products=d.products.map(function(p,i){return{id:p.id,
        name:el.querySelector('[data-pname="'+i+'"]').value,
        price:Number(el.querySelector('[data-pprice="'+i+'"]').value)};});
      fetch("/api/admin/site",{method:"PUT",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({settings:{whatsappNumber:el.querySelector("#aaWa").value},products:products})})
      .then(function(r){return r.json()}).then(function(x){
        var m=el.querySelector("#aaMsg");m.textContent=x.ok?"Save ho gaya.":"Save nahi hua.";m.hidden=false;});
    };
  });
}
})();
</script>`;

if (!process.env.VERCEL) {
  app.listen(PORT, () => console.log(`Alishop.pk chal raha hai: http://localhost:${PORT}`));
}
module.exports = app;
