// @ts-check
import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import remarkMath from 'remark-math';
import rehypeMathjax from 'rehype-mathjax';
import rehypeKatex from 'rehype-katex';
import cloudflare from '@astrojs/cloudflare';
// https://astro.build/config
export default defineConfig({
  vite: {
      plugins: [tailwindcss()],
  },

  markdown: {
      remarkPlugins: [[remarkMath, { singleDollarTextMath: true }]],
      rehypePlugins: [[rehypeKatex, 
        
        {macros: {
            "\\NP": "\\mathsf{NP}",
            "\\P": "\\mathsf{P}",
            "\\coNP": "\\mathsf{coNP}",
            "\\ZPP": "\\mathsf{ZPP}",
            "\\RP": "\\mathsf{RP}",
            "\\coRP": "\\mathsf{coRP}",
            "\\BPP": "\\mathsf{BPP}",
            "\\BQP": "\\mathsf{BQP}",
            "\\PH": "\\mathsf{PH}"
        }}]]
  },

  adapter: cloudflare()
});