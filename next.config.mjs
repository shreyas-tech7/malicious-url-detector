/** @type {import('next').NextConfig} */
const nextConfig = {
  // Next 16 writes agent rules and upgrade reminders into AGENTS.md on dev and
  // build. This repo keeps AGENTS.md under its own rules, so turn that off.
  agentRules: false,
  experimental: { agentUpgrade: false },
};

export default nextConfig;
