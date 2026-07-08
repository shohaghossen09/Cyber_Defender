import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import { Toaster } from "@/components/ui/toaster";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "Cyber Defender | AI-Powered Cybersecurity System",
  description: "Military-grade AI cybersecurity platform with real-time intrusion detection, malware analysis, and phishing protection.",
  keywords: ["cybersecurity", "IDS", "malware detection", "phishing", "AI security", "threat intelligence"],
  icons: {
    icon: "https://z-cdn.chatglm.cn/z-ai/static/logo.svg",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html: `(function(){
              function isBlocked(n){return n&&(n.indexOf('bis_')===0||n.indexOf('__processed_')===0||n.indexOf('data-bis-')===0)}
              var origSet=Element.prototype.setAttribute;
              Element.prototype.setAttribute=function(n,v){
                if(isBlocked(n))return;
                return origSet.call(this,n,v);
              };
              var origSetNS=Element.prototype.setAttributeNS;
              if(origSetNS)Element.prototype.setAttributeNS=function(ns,n,v){
                if(isBlocked(n))return;
                return origSetNS.call(this,ns,n,v);
              };
              var origSetNode=Element.prototype.setAttributeNode;
              if(origSetNode)Element.prototype.setAttributeNode=function(a){
                if(a&&isBlocked(a.name))return;
                return origSetNode.call(this,a);
              };
              var origSetNodeNS=Element.prototype.setAttributeNodeNS;
              if(origSetNodeNS)Element.prototype.setAttributeNodeNS=function(a){
                if(a&&isBlocked(a.name))return;
                return origSetNodeNS.call(this,a);
              };
              function strip(el){
                if(!el||el.nodeType!==1)return;
                var a=el.attributes;
                if(a){for(var j=a.length-1;j>=0;j--){var n=a[j].name;if(isBlocked(n))el.removeAttribute(n);}}
              }
              function scan(r){
                var els=r.querySelectorAll?r.querySelectorAll('*'):[];
                for(var i=0;i<els.length;i++)strip(els[i]);
                strip(r);
              }
              if(document.documentElement){scan(document.documentElement);scan(document.head);scan(document.body);}
              var mo=new MutationObserver(function(ms){
                for(var m=0;m<ms.length;m++){
                  if(ms[m].type==='attributes')strip(ms[m].target);
                  if(ms[m].addedNodes){for(var n=0;n<ms[m].addedNodes.length;n++){var nd=ms[m].addedNodes[n];if(nd.nodeType===1){strip(nd);scan(nd);}}}
                }
              });
              if(document.documentElement)mo.observe(document.documentElement,{childList:true,subtree:true,attributes:true});
              document.addEventListener('DOMContentLoaded',function(){scan(document.documentElement);scan(document.head);scan(document.body);});
            })();`,
          }}
        />
      </head>
      <body
        className={`${geistSans.variable} ${geistMono.variable} antialiased font-mono`}
        suppressHydrationWarning
      >
        {children}
        <Toaster />
      </body>
    </html>
  );
}
