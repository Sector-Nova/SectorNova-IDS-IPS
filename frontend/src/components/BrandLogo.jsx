import { BRAND_NAME, BRAND_TAGLINE } from "../config/brand";

export default function BrandLogo({ tagline = false }) {
  return <div className="brand">
    <svg className="brand-mark" viewBox="0 0 40 40" role="img" aria-label={`${BRAND_NAME} logo`}>
      <path d="M20 3 35 11.5v17L20 37 5 28.5v-17L20 3Z" fill="none" stroke="currentColor" strokeWidth="2.5" />
      <path d="m12 25 6-12 4 9 6-8" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
    <span>{BRAND_NAME}{tagline && <small className="brand-tagline">{BRAND_TAGLINE}</small>}</span>
  </div>;
}
