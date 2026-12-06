import { useState } from "react";
import { ShieldCheck, Link2, MessageSquareText, Phone, CreditCard, AlertTriangle, Menu, X, ArrowRight, SearchCheck, LockKeyhole } from "lucide-react";

type Kind = "message" | "url" | "phone" | "upi";
type ScanResult = { level: "high" | "suspicious" | "unknown"; title: string; reasons: string[] };

const checks: { id: Kind; label: string; hint: string; icon: typeof Link2; placeholder: string }[] = [
  { id: "message", label: "মেসেজ পরীক্ষা", hint: "সন্দেহজনক SMS, WhatsApp বা DM", icon: MessageSquareText, placeholder: "সন্দেহজনক মেসেজটি এখানে পেস্ট করুন…" },
  { id: "url", label: "লিংক পরীক্ষা", hint: "ওয়েবসাইটের ঠিকানা যাচাই", icon: Link2, placeholder: "https://example.com" },
  { id: "phone", label: "ফোন নম্বর", hint: "অজানা নম্বর সম্পর্কে সতর্কতা", icon: Phone, placeholder: "+91 98765 43210" },
  { id: "upi", label: "UPI ID", hint: "UPI ঠিকানার গঠন পরীক্ষা", icon: CreditCard, placeholder: "name@bank" }
];

function analyze(kind: Kind, value: string): ScanResult {
  const v = value.trim();
  const reasons: string[] = [];
  if (kind === "url") {
    try {
      const u = new URL(v);
      const hostname = u.hostname.toLowerCase().replace(/\.$/, "");
      const socialPlatforms = [
        { name: "Instagram", domains: ["instagram.com"], path: /^\/(p|reel|reels|stories|tv)\//i },
        { name: "Facebook", domains: ["facebook.com", "fb.watch"], path: /^\// },
        { name: "YouTube", domains: ["youtube.com", "youtu.be"], path: /^\// },
        { name: "TikTok", domains: ["tiktok.com"], path: /^\// },
        { name: "X", domains: ["x.com", "twitter.com"], path: /^\// }
      ];
      const platform = socialPlatforms.find(item =>
        item.domains.some(domain => hostname === domain || hostname.endsWith("." + domain))
      );
      const mentionedBrand = socialPlatforms.find(item =>
        item.domains.some(domain => {
          const brand = domain.split(".")[0];
          return hostname.includes(brand) && hostname !== domain && !hostname.endsWith("." + domain);
        })
      );

      if (!["http:", "https:"].includes(u.protocol)) reasons.push("অপ্রত্যাশিত URL protocol");
      if (u.protocol !== "https:") reasons.push("HTTPS ব্যবহার করা হচ্ছে না");
      if (u.username || u.password) reasons.push("লিংকে username/password রয়েছে");
      if (hostname.includes("xn--")) reasons.push("Punycode domain — অক্ষর নকল করার ঝুঁকি থাকতে পারে");
      if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) reasons.push("ডোমেইনের বদলে সরাসরি IP ঠিকানা");

      if (mentionedBrand) {
        reasons.push("ডোমেইনে " + mentionedBrand.name + "-এর নাম আছে, কিন্তু এটি পরিচিত অফিসিয়াল ডোমেইন নয়");
      } else if (platform && reasons.length === 0) {
        const isKnownContentLink = platform.path.test(u.pathname);
        return {
          level: "unknown",
          title: platform.name + (isKnownContentLink ? " লিংক শনাক্ত হয়েছে — কনটেন্ট যাচাই করা যায়নি" : " ডোমেইন শনাক্ত হয়েছে — কনটেন্ট যাচাই করা যায়নি"),
          reasons: [
            "লিংকটি " + platform.name + "-এর পরিচিত ডোমেইনে রয়েছে।",
            "পোস্ট, প্রোফাইল, মন্তব্য, অ্যাকাউন্টের সত্যতা বা পোস্টের ভিতরের লিংক পরীক্ষা করা হয়নি।",
            "অফিসিয়াল প্ল্যাটফর্মেও প্রতারণামূলক পোস্ট বা অ্যাকাউন্ট থাকতে পারে। লিংকটি নিরাপদ—এমন নিশ্চয়তা নয়।"
          ]
        };
      }

      if (/(login|verify|kyc|wallet|bank|prize|claim|gift|update)/i.test(hostname + u.pathname)) {
        reasons.push("লিংকে লগইন/যাচাই/পুরস্কার-সংক্রান্ত শব্দ রয়েছে");
      }
    } catch { reasons.push("সঠিক URL format নয়"); }
  } else if (kind === "message") {
    if (/(urgent|immediately|তাড়াতাড়ি|এখনই|শেষ সুযোগ|account blocked|account suspended)/i.test(v)) reasons.push("জরুরি চাপ সৃষ্টি করার ভাষা রয়েছে");
    if (/(otp|password|পাসওয়ার্ড|পিন|pin|cvv|bank details)/i.test(v)) reasons.push("গোপন OTP/PIN/পাসওয়ার্ড চাওয়া হচ্ছে");
    if (/(click|link|লিংক|verify|যাচাই|claim|পুরস্কার|লটারি)/i.test(v)) reasons.push("লিংকে ক্লিক বা পুরস্কার দাবি করতে বলা হয়েছে");
    if (/(upi|collect request|টাকা পাঠান|send money)/i.test(v)) reasons.push("টাকা পাঠানো বা UPI অনুমোদনের অনুরোধ থাকতে পারে");
  } else if (kind === "phone") {
    const digits = v.replace(/\D/g, "");
    if (digits.length < 10 || digits.length > 13) reasons.push("নম্বরের দৈর্ঘ্য প্রত্যাশিত সীমার বাইরে");
    if (/^(\+?91)?0{5,}/.test(v.replace(/[\s-]/g, ""))) reasons.push("অস্বাভাবিক পুনরাবৃত্ত digit রয়েছে");
  } else {
    if (!/^[\w.-]{2,256}@[\w.-]{2,64}$/.test(v)) reasons.push("UPI ID-এর সাধারণ format-এর সঙ্গে মিলছে না");
    if (/(refund|cashback|reward|collect)/i.test(v)) reasons.push("শুধু UPI ID দেখে পেমেন্ট অনুরোধের সত্যতা যাচাই করা যায় না");
  }
  if (reasons.length >= 2 || (kind === "message" && reasons.some(x => /OTP|PIN|পাসওয়ার্ড/.test(x)))) {
    return { level: "high", title: "উচ্চ ঝুঁকির সংকেত", reasons };
  }
  if (reasons.length) return { level: "suspicious", title: "সতর্ক থাকুন", reasons };
  return { level: "unknown", title: "যাচাই করা যায়নি", reasons: ["স্থানীয় প্রাথমিক পরীক্ষায় নির্দিষ্ট ঝুঁকির সংকেত মেলেনি। এটি নিরাপদ হওয়ার প্রমাণ নয়।"] };
}

export default function App() {
  const [active, setActive] = useState<Kind>("message");
  const [value, setValue] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [mobileMenu, setMobileMenu] = useState(false);
  const [page, setPage] = useState("home");
  const selected = checks.find(c => c.id === active)!;
  const runCheck = () => { if (value.trim()) setResult(analyze(active, value)); };
  const changeKind = (id: Kind) => { setActive(id); setValue(""); setResult(null); };

  return <div className="app-shell">
    <header className="topbar"><a className="brand" href="#" onClick={() => setPage("home")}><span className="brand-icon"><ShieldCheck size={23}/></span><span>Safe<span>Bondhu</span><small>ডিজিটাল নিরাপত্তার সঙ্গী</small></span></a>
      <button className="menu-toggle" onClick={() => setMobileMenu(!mobileMenu)} aria-label="মেনু">{mobileMenu ? <X/> : <Menu/>}</button>
      <nav className={mobileMenu ? "nav open" : "nav"}>{[["home","হোম"],["alerts","স্ক্যাম সতর্কতা"],["guides","শিখুন"],["report","রিপোর্ট করুন"],["help","জরুরি সাহায্য"]].map(([id,label]) => <button key={id} className={page===id?"active":""} onClick={() => {setPage(id);setMobileMenu(false)}}>{label}</button>)}</nav>
      <button className="login-btn" onClick={() => setPage("account")}><LockKeyhole size={16}/> অ্যাকাউন্ট</button>
    </header>

    {page === "home" && <>
      <section className="hero"><div className="hero-copy"><div className="eyebrow"><span/> বাংলা ভাষায় অনলাইন নিরাপত্তা</div><h1>সন্দেহ হলে,<br/><em>SafeBondhu</em> আছে।</h1><p>সন্দেহজনক মেসেজ, লিংক, ফোন নম্বর বা UPI ID সম্পর্কে প্রাথমিক সতর্কতা পান। সচেতন থাকুন, নিরাপদ থাকুন।</p><button className="primary-btn" onClick={() => document.getElementById("checker")?.scrollIntoView({behavior:"smooth"})}>এখনই পরীক্ষা করুন <ArrowRight size={18}/></button><div className="hero-note"><ShieldCheck size={15}/> আপনার ইনপুট ডিফল্টভাবে সংরক্ষণ করা হয় না</div></div><div className="hero-art"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="shield-illustration"><ShieldCheck size={104}/></div><div className="float-card"><span className="pulse"/> নিরাপত্তা সচেতনতা <b>সবার আগে</b></div></div></section>
      <section className="trust-strip"><div><b>বাংলা-প্রথম</b><span>সহজ ভাষায় গাইড</span></div><div><b>গোপনীয়তা</b><span>অপ্রয়োজনীয় ডেটা নয়</span></div><div><b>স্বচ্ছ ফলাফল</b><span>সীমাবদ্ধতা স্পষ্ট</span></div></section>
      <section className="checker-section" id="checker"><div className="section-heading"><span className="eyebrow">ফ্রি প্রাথমিক পরীক্ষা</span><h2>কী যাচাই করতে চান?</h2><p>একটি ধরন বেছে নিয়ে তথ্য দিন। সংবেদনশীল তথ্য কখনও শেয়ার করবেন না।</p></div>
        <div className="checker-layout"><div className="check-tabs">{checks.map(c => <button key={c.id} className={active===c.id?"selected":""} onClick={() => changeKind(c.id)}><c.icon size={20}/><span><b>{c.label}</b><small>{c.hint}</small></span><ArrowRight size={16}/></button>)}</div>
        <div className="check-panel"><div className="panel-title"><selected.icon/><div><b>{selected.label}</b><small>তথ্যটি এখানে দিন</small></div></div><textarea value={value} onChange={e => {setValue(e.target.value);setResult(null)}} placeholder={selected.placeholder} rows={5} maxLength={active==="message"?3000:500}/><div className="input-foot"><span>{value.length} অক্ষর</span><span>OTP / PIN / পাসওয়ার্ড দেবেন না</span></div><button className="primary-btn full" onClick={runCheck} disabled={!value.trim()}><SearchCheck size={18}/> পরীক্ষা করুন</button>
          {result && <div className={"result-card "+result.level}><div className="result-title"><AlertTriangle size={20}/><b>{result.title}</b></div><ul>{result.reasons.map((r,i)=><li key={i}>{r}</li>)}</ul><p>এটি কেবল প্রাথমিক স্থানীয় বিশ্লেষণ; নিশ্চিত নিরাপত্তা বা অপরাধের প্রমাণ নয়।</p></div>}
        </div></div>
      </section>
      <section className="steps"><div className="section-heading"><span className="eyebrow">সচেতনতার ৩ ধাপ</span><h2>নিরাপদ থাকার সহজ অভ্যাস</h2></div><div className="step-grid"><article><span>01</span><h3>থামুন</h3><p>অচেনা লিংক, কল বা জরুরি পেমেন্ট অনুরোধে তাড়াহুড়ো করবেন না।</p></article><article><span>02</span><h3>যাচাই করুন</h3><p>অফিসিয়াল অ্যাপ বা ওয়েবসাইট থেকে তথ্য মিলিয়ে নিন।</p></article><article><span>03</span><h3>রিপোর্ট করুন</h3><p>প্রতারণার শিকার হলে দ্রুত সরকারি চ্যানেলে জানান।</p></article></div></section>
    </>}
    {page === "alerts" && <InfoPage title="স্ক্যাম সতর্কতা" desc="নতুন প্রতারণার কৌশল সম্পর্কে সতর্ক থাকুন। এই প্রাথমিক সংস্করণে লাইভ সতর্কতার ফিড সংযুক্ত নয়।" items={["OTP বা UPI PIN কাউকে বলবেন না","অচেনা Collect Request অনুমোদন করবেন না","KYC বন্ধ হওয়ার ভয় দেখানো মেসেজে লিংকে ক্লিক করবেন না"]}/>}
    {page === "guides" && <InfoPage title="নিরাপত্তা শিখুন" desc="প্রতিদিনের ডিজিটাল নিরাপত্তার কয়েকটি জরুরি নিয়ম।" items={["ব্যাংক কখনও ফোনে OTP/PIN চাইবে না","অ্যাপ শুধু অফিসিয়াল Play Store বা App Store থেকে ইনস্টল করুন","স্ক্রিন-শেয়ারিং অ্যাপ দিয়ে ব্যাংকিং করবেন না","একই পাসওয়ার্ড একাধিক জায়গায় ব্যবহার করবেন না"]}/>}
    {page === "report" && <InfoPage title="প্রতারণার রিপোর্ট" desc="এই ডেমো সংস্করণে রিপোর্ট জমা দেওয়ার ফর্ম এখনও সংযুক্ত নয়। জরুরি রিপোর্ট সরকারি পোর্টালে করুন।" items={["সাইবার অপরাধ হেল্পলাইন: 1930","সরকারি পোর্টাল: cybercrime.gov.in","প্রমাণ হিসেবে মেসেজ/লেনদেনের রসিদ সংরক্ষণ করুন"]}/>}
    {page === "help" && <InfoPage title="জরুরি সাহায্য" desc="ভারতে সাইবার প্রতারণার শিকার হলে দ্রুত সরকারি সহায়তা নিন।" items={["হেল্পলাইন 1930 — আর্থিক সাইবার প্রতারণা","National Cyber Crime Reporting Portal — https://cybercrime.gov.in/","Sanchar Saathi — https://sancharsaathi.gov.in/","CERT-In — https://www.cert-in.org.in/"]}/>}
    {page === "account" && <InfoPage title="অ্যাকাউন্ট" desc="ব্যবহারকারী লগইন/রেজিস্ট্রেশন পরবর্তী ধাপে Supabase Auth-এর সঙ্গে যুক্ত হবে।" items={["অতিথি হিসেবে প্রাথমিক checker ব্যবহার করা যায়","এই সংস্করণে ব্যক্তিগত scan history সংরক্ষিত হয় না","অ্যাডমিন সুবিধা চালুর আগে MFA ও role-based access আবশ্যক"]}/>}
    <footer><div className="footer-brand"><ShieldCheck/> SafeBondhu</div><p>সচেতনতা বাড়াই, অনলাইন প্রতারণা কমাই।</p><div className="footer-links"><a href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">সাইবার ক্রাইম পোর্টাল</a><a href="https://sancharsaathi.gov.in/" target="_blank" rel="noreferrer">সঞ্চার সাথী</a><a href="https://www.cert-in.org.in/" target="_blank" rel="noreferrer">CERT-In</a></div><small>© {new Date().getFullYear()} SafeBondhu. এটি সরকারি পরিষেবা নয় এবং নিশ্চিত নিরাপত্তার গ্যারান্টি দেয় না।</small></footer>
  </div>;
}
function InfoPage({title,desc,items}:{title:string;desc:string;items:string[]}) {
  return <main className="info-page"><span className="eyebrow">SafeBondhu তথ্যকেন্দ্র</span><h1>{title}</h1><p>{desc}</p><div className="info-list">{items.map((x,i)=><article key={i}><ShieldCheck/><span>{x}</span></article>)}</div></main>;
}