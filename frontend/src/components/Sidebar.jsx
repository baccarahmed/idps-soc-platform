import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import {
  Activity,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  FileText,
  GitMerge,
  Network,
  RotateCcw,
  PlayCircle,
  Search,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from 'lucide-react';

/**
 * Barre latérale « glassmorphism » — adaptation React de la référence visuelle.
 *
 * L'état de repli est partagé via un contexte (équivalent de `useState('...')`
 * dans Nuxt) et persisté dans un cookie pour conserver la préférence au
 * rechargement. Dans cette application Vite (sans SSR), lire le cookie dès
 * l'initialisation évite tout saut visuel au premier rendu.
 */

const COOKIE_NAME = 'sidebar-collapsed';
const COOKIE_MAX_AGE = 60 * 60 * 24 * 365;
const MOBILE_QUERY = '(max-width: 767px)';
const STREAMLIT_URL = 'http://localhost:8501';

/**
 * @typedef {{
 *   id: string,
 *   label: string,
 *   icon: object,
 *   view?: string,
 *   badge?: number,
 *   secondary?: boolean,
 *   action?: 'dashboard' | 'reset-view',
 * }} MenuEntry
 *
 * @typedef {{ label: string, items: MenuEntry[] }} MenuSection
 */

// Libellés alignés sur les écrans existants : vues React de `App.jsx` et
// pages du tableau de bord analyste Streamlit (`soc_platform/dashboard`).
/** @type {MenuSection[]} */
const MENU_SECTIONS = [
  {
    label: 'Analyse',
    items: [
      { id: 'traffic', label: 'Analyse du trafic', icon: Activity, view: 'traffic' },
      { id: 'events', label: 'Événements', icon: ScrollText, view: 'events' },
      { id: 'sensors', label: 'Santé des capteurs', icon: Wifi, view: 'sensors' },
      { id: 'rules', label: 'Éditeur de règles', icon: FileText, view: 'rules' },
      { id: 'soc-indicators', label: 'Indicateurs SOC', icon: BarChart3, view: 'socIndicators' },
      { id: 'topology', label: 'Topologie réseau', icon: Network, view: 'networkTopology' },
      { id: 'threat-intelligence', label: 'Indicateur de menace', icon: ShieldAlert, view: 'threatIntelligence' },
      { id: 'hids', label: 'Détections hôte (HIDS)', icon: ShieldCheck, view: 'hids' },
      { id: 'unified-soc', label: 'SOC unifié', icon: GitMerge, view: 'unifiedSoc' },
    ],
  },
  {
    label: 'Outils',
    items: [
      { id: 'simulation', label: 'Simulation IA', icon: PlayCircle, view: 'simulation' },
    ],
  },
];

/** @type {MenuEntry[]} */
const GENERAL_ITEMS = [
  { id: 'dashboard', label: 'Tableau de bord analyste', icon: ExternalLink, action: 'dashboard' },
  { id: 'reset-view', label: 'Réinitialiser la vue', icon: RotateCcw, action: 'reset-view' },
];

// `view` est la source de vérité de la route dans cette application Vite.
// Une seule entrée par vue peut être active : évite les doubles surlignages.
const ACTIVE_ENTRY_BY_VIEW = Object.fromEntries(
  MENU_SECTIONS.flatMap((section) => section.items)
    .filter((item) => item.view && !item.secondary)
    .map((item) => [item.view, item.id]),
);

function readCollapsedCookie() {
  if (typeof document === 'undefined') return false;
  const entry = document.cookie
    .split('; ')
    .find((cookie) => cookie.startsWith(`${COOKIE_NAME}=`));
  return entry ? entry.slice(COOKIE_NAME.length + 1) === '1' : false;
}

function isMobileViewport() {
  return typeof window !== 'undefined' && window.matchMedia(MOBILE_QUERY).matches;
}

const SidebarContext = createContext(null);

export function SidebarProvider({ children }) {
  const [collapsed, setCollapsed] = useState(readCollapsedCookie);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [isMobile, setIsMobile] = useState(isMobileViewport);

  useEffect(() => {
    document.cookie = `${COOKIE_NAME}=${collapsed ? '1' : '0'}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
  }, [collapsed]);

  useEffect(() => {
    const media = window.matchMedia(MOBILE_QUERY);
    const handleChange = (event) => {
      setIsMobile(event.matches);
      setDrawerOpen(false);
    };
    media.addEventListener('change', handleChange);
    return () => media.removeEventListener('change', handleChange);
  }, []);

  const toggleCollapsed = useCallback(() => setCollapsed((value) => !value), []);
  const openDrawer = useCallback(() => setDrawerOpen(true), []);
  const closeDrawer = useCallback(() => setDrawerOpen(false), []);

  // En dessous de 768px, la barre devient un tiroir : le bouton n'est plus un
  // repli mais une ouverture/fermeture de ce tiroir.
  const toggle = useCallback(() => {
    if (window.matchMedia(MOBILE_QUERY).matches) {
      setDrawerOpen((value) => !value);
    } else {
      setCollapsed((value) => !value);
    }
  }, []);

  useEffect(() => {
    const handleKeyDown = (event) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'b') {
        event.preventDefault();
        toggle();
      }
      if (event.key === 'Escape') setDrawerOpen(false);
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [toggle]);

  const value = useMemo(
    () => ({
      collapsed,
      isMobile,
      drawerOpen,
      toggle,
      toggleCollapsed,
      openDrawer,
      closeDrawer,
    }),
    [collapsed, isMobile, drawerOpen, toggle, toggleCollapsed, openDrawer, closeDrawer],
  );

  return <SidebarContext.Provider value={value}>{children}</SidebarContext.Provider>;
}

export function useSidebar() {
  const context = useContext(SidebarContext);
  if (!context) {
    throw new Error('useSidebar doit être utilisé à l’intérieur de SidebarProvider');
  }
  return context;
}

export default function Sidebar({ view, onNavigate, onResetView, onSearch }) {
  const { collapsed, isMobile, drawerOpen, toggle, closeDrawer } = useSidebar();

  // Sur mobile le panneau reste à pleine largeur : seul le tiroir le masque.
  const isCollapsed = collapsed && !isMobile;
  const expanded = isMobile ? drawerOpen : !isCollapsed;

  const panelClassName = [
    'sidebar-panel',
    isCollapsed ? 'is-collapsed' : '',
    drawerOpen ? 'is-drawer-open' : '',
  ]
    .filter(Boolean)
    .join(' ');

  const renderEntry = (item) => {
    const Icon = item.icon;
    const isActive = Boolean(item.view && ACTIVE_ENTRY_BY_VIEW[view] === item.id);
    const accessibleLabel = isCollapsed
      ? `${item.label}${item.badge ? `, ${item.badge} alertes` : ''}`
      : undefined;

    const handleClick = () => {
      if (item.action === 'reset-view') {
        onResetView?.();
      } else if (item.action === 'dashboard') {
        window.open(STREAMLIT_URL, '_blank', 'noopener,noreferrer');
      } else if (item.view) {
        onNavigate?.(item.view);
      }
      closeDrawer();
    };

    return (
      <li key={item.id}>
        <button
          type="button"
          className={`sb-item${isActive ? ' active' : ''}`}
          aria-current={isActive ? 'page' : undefined}
          aria-label={accessibleLabel}
          data-tooltip={isCollapsed ? item.label : undefined}
          onClick={handleClick}
        >
          <Icon size={18} strokeWidth={2} aria-hidden="true" />
          {!isCollapsed && <span className="sb-item-label">{item.label}</span>}
          {item.badge != null && (
            <span className="sb-badge" aria-hidden="true">
              {item.badge}
            </span>
          )}
        </button>
      </li>
    );
  };

  return (
    <>
      <aside className={panelClassName} aria-label="Barre latérale">
        <button
          type="button"
          className="sb-toggle"
          onClick={toggle}
          aria-label={
            expanded
              ? isMobile
                ? 'Fermer le menu latéral'
                : 'Réduire la barre latérale'
              : isMobile
                ? 'Ouvrir le menu latéral'
                : 'Déployer la barre latérale'
          }
          aria-expanded={expanded}
          title="Ctrl / Cmd + B"
        >
          <ChevronLeft size={16} strokeWidth={2.2} aria-hidden="true" />
        </button>

        <div className="sb-header">
          {isCollapsed ? (
            <span className="sb-brand-letter" aria-label="IDPS SOC">
              S
            </span>
          ) : (
            <>
              <span className="sb-brand-text">IDPS SOC</span>
            </>
          )}
        </div>

        <button
          type="button"
          className="sb-profile"
          onClick={() => {
            onResetView?.();
            closeDrawer();
          }}
          aria-label="Réinitialiser la vue et le mode temps réel"
        >
          <span className="sb-avatar" aria-hidden="true">
            S
          </span>
          {!isCollapsed && (
            <>
              <span className="sb-profile-info">
                <span className="sb-profile-name">Analyste SOC</span>
                <span className="sb-profile-sub">Retour au temps réel</span>
              </span>
              <ChevronRight
                size={14}
                className="sb-profile-chevron"
                strokeWidth={2}
                aria-hidden="true"
              />
            </>
          )}
        </button>

        {isCollapsed ? (
          <button
            type="button"
            className="sb-search-button"
            onClick={onSearch}
            aria-label="Rechercher une vue"
            data-tooltip="Rechercher"
          >
            <Search size={18} strokeWidth={2} aria-hidden="true" />
          </button>
        ) : (
          <div className="sb-search">
            <Search size={15} strokeWidth={2} className="sb-search-icon" aria-hidden="true" />
            <input
              type="search"
              className="sb-search-input"
              placeholder="RECHERCHER UNE VUE..."
              aria-label="Rechercher une vue"
              readOnly
              onClick={onSearch}
            />
          </div>
        )}

        <nav className="sb-scroll" aria-label="Navigation principale">
          {MENU_SECTIONS.map((section) => (
            <div className="sb-section" key={section.label}>
              <div className="sb-divider" aria-hidden="true" />
              <div className="sb-section-label">{section.label}</div>
              <ul className="sb-menu">{section.items.map(renderEntry)}</ul>
            </div>
          ))}
        </nav>

        <div className="sb-section sb-section--general">
          <div className="sb-divider" aria-hidden="true" />
          <ul className="sb-menu">{GENERAL_ITEMS.map(renderEntry)}</ul>
        </div>
      </aside>

      {isMobile && drawerOpen && (
        <button
          type="button"
          className="sb-backdrop"
          aria-label="Fermer le menu latéral"
          onClick={closeDrawer}
        />
      )}
    </>
  );
}
