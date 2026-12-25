import {
  Activity,
  ChartLine,
  Cog,
  Lock,
  Network,
  Route,
  Server,
  Shield,
  Stethoscope,
  Wifi,
} from '@lucide/vue'

import type { Component } from 'vue'

import DashboardView from '@/views/DashboardView.vue'

/**
 * The sidebar, written once for the router, the sidebar and the tab strips.
 *
 * Three tiers, each with a test for what goes where:
 *
 * - An item is an area of the product (Firewall, Services, System). It is a
 *   sidebar row and a path segment. With pages, its row opens their list and
 *   its bare path lands on the first.
 * - A page is a noun you would say in a sentence: "open NAT", "go to DNS". It
 *   is a path segment under its item with its own route and heading, and the
 *   sidebar lists it while its item is open.
 * - A tab is a facet of a page that shares its subject but not its screen:
 *   DHCP has IPv4, IPv6 and Leases. It lives in the URL hash, never nests,
 *   and never carries its own heading.
 *
 * Related forms short enough to scan together stay stacked on one page (the
 * three NAT tables); once a page would need a table of contents it has grown
 * into tabs. Live views sit as the last tab or page of the thing they report
 * on; Diagnostics is the home for tools with no configuration behind them.
 */

/** One tab of a page: its hash value and its label. */
export interface Tab {
  value: string
  label: string
}

export interface Page {
  /** Segment under the item. */
  path: string
  /** Sidebar row and page heading. */
  label: string
  /** The component, imported lazily. */
  view: () => Promise<unknown>
  /** Facets the page renders with AppTabs, first is the default. */
  tabs?: Tab[]
  /** The page renders PageHeader itself, to fill its slots. */
  ownHeader?: boolean
  /** The page edits the draft; without one it says so. */
  needsConfig?: boolean
  /** The page is for admins; others neither see nor reach it. */
  adminOnly?: boolean
}

export interface NavItem {
  /** Path. */
  to: string
  /** Sidebar row. */
  label: string
  icon: Component
  /** Component for an item that is one page. */
  view?: Component | (() => Promise<unknown>)
  /** Facets of a one-page item. */
  tabs?: Tab[]
  /** Pages of an item that has several. */
  pages?: Page[]
  /** A line under the heading of every page. */
  intro?: string
  /** Default for the item's pages. */
  needsConfig?: boolean
}

export const NAV: NavItem[] = [
  { to: '/', label: 'Dashboard', icon: Activity, view: DashboardView },
  {
    to: '/routing',
    label: 'Routing',
    icon: Route,
    view: () => import('@/views/RoutingView.vue'),
    tabs: [
      { value: 'gateways', label: 'Gateways' },
      { value: 'routes', label: 'Routes' },
      { value: 'events', label: 'Events' },
    ],
  },
  {
    to: '/interfaces',
    label: 'Interfaces',
    icon: Network,
    view: () => import('@/views/InterfacesView.vue'),
    tabs: [
      { value: 'interfaces', label: 'Interfaces' },
      { value: 'zones', label: 'Zones' },
    ],
  },
  {
    to: '/firewall',
    label: 'Firewall',
    icon: Shield,
    needsConfig: true,
    pages: [
      { path: 'rules', label: 'Rules', view: () => import('@/views/firewall/RulesPage.vue') },
      { path: 'aliases', label: 'Aliases', view: () => import('@/views/firewall/AliasesPage.vue') },
      {
        path: 'schedules',
        label: 'Schedules',
        view: () => import('@/views/firewall/SchedulesPage.vue'),
      },
      { path: 'nat', label: 'NAT', view: () => import('@/views/firewall/NatPage.vue') },
      {
        path: 'protection',
        label: 'Protection',
        view: () => import('@/views/firewall/ProtectionPage.vue'),
      },
      { path: 'log', label: 'Log', view: () => import('@/views/firewall/LogPage.vue') },
    ],
  },
  {
    to: '/services',
    label: 'Services',
    icon: Server,
    needsConfig: true,
    pages: [
      {
        path: 'dhcp',
        ownHeader: true,
        label: 'DHCP',
        view: () => import('@/views/services/DhcpPage.vue'),
        tabs: [
          { value: 'v4', label: 'IPv4' },
          { value: 'v6', label: 'IPv6' },
          { value: 'leases', label: 'Leases' },
          { value: 'log', label: 'Log' },
        ],
      },
      {
        path: 'discovery',
        ownHeader: true,
        label: 'Discovery',
        view: () => import('@/views/services/DiscoveryPage.vue'),
        tabs: [
          { value: 'settings', label: 'Settings' },
          { value: 'log', label: 'Log' },
          { value: 'announcements', label: 'Announcements' },
        ],
      },
      {
        path: 'dns',
        ownHeader: true,
        label: 'DNS',
        view: () => import('@/views/services/DnsPage.vue'),
        tabs: [
          { value: 'resolver', label: 'Resolver' },
          { value: 'names', label: 'Names' },
          { value: 'blocking', label: 'Blocking' },
          { value: 'enforcement', label: 'Enforcement' },
          { value: 'queries', label: 'Queries' },
        ],
      },
      {
        path: 'ddns',
        label: 'Dynamic DNS',
        view: () => import('@/views/services/DdnsPage.vue'),
      },
      {
        path: 'time',
        ownHeader: true,
        label: 'NTP',
        view: () => import('@/views/services/TimePage.vue'),
      },
      {
        path: 'proxy',
        ownHeader: true,
        label: 'Reverse Proxy',
        view: () => import('@/views/services/ProxyPage.vue'),
        tabs: [
          { value: 'service', label: 'Settings' },
          { value: 'sites', label: 'Sites' },
          { value: 'pools', label: 'Pools' },
          { value: 'waf', label: 'WAF' },
          { value: 'events', label: 'Events' },
          { value: 'requests', label: 'Requests' },
        ],
      },
      {
        path: 'upnp',
        ownHeader: true,
        label: 'UPnP',
        view: () => import('@/views/services/UpnpPage.vue'),
        tabs: [
          { value: 'service', label: 'Settings' },
          { value: 'mappings', label: 'Mappings' },
        ],
      },
      { path: 'wol', label: 'Wake on LAN', view: () => import('@/views/services/WolPage.vue') },
    ],
  },
  {
    to: '/vpn',
    label: 'VPN',
    icon: Lock,
    needsConfig: true,
    pages: [
      {
        path: 'wireguard',
        ownHeader: true,
        label: 'WireGuard',
        view: () => import('@/views/vpn/WireguardPage.vue'),
        tabs: [
          { value: 'tunnels', label: 'Tunnels' },
          { value: 'peers', label: 'Peers' },
          { value: 'log', label: 'Log' },
        ],
      },
      {
        path: 'tailscale',
        ownHeader: true,
        label: 'Tailscale',
        view: () => import('@/views/vpn/TailscalePage.vue'),
        tabs: [
          { value: 'settings', label: 'Settings' },
          { value: 'peers', label: 'Peers' },
          { value: 'log', label: 'Log' },
        ],
      },
      {
        path: 'openvpn',
        ownHeader: true,
        label: 'OpenVPN',
        view: () => import('@/views/vpn/OpenvpnPage.vue'),
        tabs: [{ value: 'tunnels', label: 'Tunnels' }],
      },
    ],
  },
  {
    to: '/wireless',
    label: 'Wireless',
    icon: Wifi,
    needsConfig: true,
    view: () => import('@/views/WirelessView.vue'),
    tabs: [
      { value: 'radios', label: 'Radios' },
      { value: 'networks', label: 'Networks' },
      { value: 'clients', label: 'Clients' },
      { value: 'log', label: 'Log' },
    ],
  },
  {
    to: '/traffic',
    label: 'Traffic',
    icon: ChartLine,
    needsConfig: true,
    pages: [
      {
        path: 'usage',
        label: 'Usage',
        view: () => import('@/views/traffic/UsagePage.vue'),
        tabs: [
          { value: 'interfaces', label: 'Interfaces' },
          { value: 'devices', label: 'Devices' },
          { value: 'destinations', label: 'Destinations' },
        ],
      },
      {
        path: 'shaping',
        label: 'Shaping',
        view: () => import('@/views/traffic/ShapingPage.vue'),
        tabs: [
          { value: 'bandwidth', label: 'Bandwidth' },
          { value: 'priorities', label: 'Priorities' },
          { value: 'live', label: 'Queues' },
        ],
      },
    ],
  },
  {
    to: '/system',
    label: 'System',
    icon: Cog,
    pages: [
      {
        path: 'general',
        label: 'General',
        view: () => import('@/views/system/GeneralPage.vue'),
        needsConfig: true,
      },
      {
        path: 'certificates',
        label: 'Certificates',
        view: () => import('@/views/system/CertificatesPage.vue'),
        needsConfig: true,
        tabs: [
          { value: 'certificates', label: 'Certificates' },
          { value: 'accounts', label: 'ACME Accounts' },
        ],
      },
      {
        path: 'dns-providers',
        label: 'DNS Providers',
        view: () => import('@/views/system/DnsProvidersPage.vue'),
        needsConfig: true,
      },
      {
        path: 'accounts',
        label: 'Accounts',
        view: () => import('@/views/system/AccountsPage.vue'),
        adminOnly: true,
        tabs: [
          { value: 'accounts', label: 'Accounts' },
          { value: 'audit', label: 'Audit Log' },
        ],
      },
      {
        path: 'host',
        label: 'Operating System',
        view: () => import('@/views/system/HostPage.vue'),
      },
      {
        path: 'services',
        label: 'Services',
        view: () => import('@/views/system/ServicesPage.vue'),
      },
      { path: 'updates', label: 'Updates', view: () => import('@/views/system/UpdatesPage.vue') },
      {
        path: 'configuration',
        label: 'Configuration',
        view: () => import('@/views/system/ConfigurationPage.vue'),
        needsConfig: true,
        tabs: [
          { value: 'history', label: 'History' },
          { value: 'backup', label: 'Backup' },
          { value: 'remote', label: 'Remote Backup' },
          { value: 'unused', label: 'Unused' },
        ],
      },
      {
        path: 'notifications',
        label: 'Notifications',
        view: () => import('@/views/system/NotificationsPage.vue'),
        needsConfig: true,
      },
      { path: 'crons', label: 'Cron Jobs', view: () => import('@/views/system/CronsPage.vue') },
    ],
  },
  {
    to: '/diagnostics',
    label: 'Diagnostics',
    icon: Stethoscope,
    pages: [
      {
        path: 'ping',
        label: 'Ping and Traceroute',
        view: () => import('@/views/diagnostics/PingPage.vue'),
      },
      {
        path: 'connections',
        label: 'Connections',
        view: () => import('@/views/diagnostics/ConnectionsPage.vue'),
      },
      {
        path: 'neighbours',
        label: 'ARP and NDP',
        view: () => import('@/views/diagnostics/NeighboursPage.vue'),
      },
      {
        path: 'ruleset',
        label: 'Ruleset',
        view: () => import('@/views/diagnostics/RulesetPage.vue'),
      },
      {
        path: 'capture',
        label: 'Packet Capture',
        view: () => import('@/views/diagnostics/CapturePage.vue'),
      },
      {
        path: 'drives',
        ownHeader: true,
        label: 'Drives',
        view: () => import('@/views/diagnostics/DrivesPage.vue'),
      },
      { path: 'logs', label: 'Logs', view: () => import('@/views/diagnostics/LogsPage.vue') },
      {
        path: 'log-analysis',
        label: 'Log Analysis',
        view: () => import('@/views/diagnostics/LogAnalysisPage.vue'),
      },
    ],
  },
]
