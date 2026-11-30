import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  BarChart3,
  FileText,
  Network,
  PlayCircle,
  RotateCcw,
  ScrollText,
  ShieldAlert,
  Search,
  Wifi,
} from 'lucide-react';

/**
 * Palette de commandes (Ctrl/Cmd + K).
 *
 * Les entrées de navigation pointent vers les vues réelles de `App.jsx` :
 * une seule fiche par vue, y compris les trois vues récemment ajoutées
 * (indicateurs SOC, topologie, simulation). Aucune entrée n'est dupliquée
 * et une recherche sans résultat ne rend aucun élément « fantôme ».
 */
const COMMANDS = [
  { id: 'traffic', type: 'nav', label: 'Analyse du trafic', icon: Activity },
  { id: 'events', type: 'nav', label: 'Événements', icon: ScrollText },
  { id: 'sensors', type: 'nav', label: 'Santé des capteurs', icon: Wifi },
  { id: 'rules', type: 'nav', label: 'Éditeur de règles', icon: FileText },
  { id: 'socIndicators', type: 'nav', label: 'Indicateurs SOC', icon: BarChart3 },
  { id: 'networkTopology', type: 'nav', label: 'Topologie réseau', icon: Network },
  { id: 'threatIntelligence', type: 'nav', label: 'Indicateur de menace', icon: ShieldAlert },
  { id: 'simulation', type: 'nav', label: 'Simulation IA', icon: PlayCircle },
  { id: 'reset-view', type: 'action', label: 'Réinitialiser la vue', icon: RotateCcw },
];

const optionId = (command) => `commande-${command.id}`;

export default function CommandPalette({ open, onClose, onNavigate, onAction }) {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef(null);

  const filteredCommands = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase('fr-FR');
    if (!needle) return COMMANDS;
    return COMMANDS.filter((command) =>
      command.label.toLocaleLowerCase('fr-FR').includes(needle),
    );
  }, [query]);

  // Garder la sélection dans les limites de la liste filtrée et rendre
  // la focus à l'élément actif avant l'ouverture de la palette.
  useEffect(() => {
    if (!open) return undefined;
    const previouslyFocused = document.activeElement;
    setSelectedIndex(0);
    inputRef.current?.focus();
    return () => {
      if (previouslyFocused instanceof HTMLElement && previouslyFocused.isConnected) {
        previouslyFocused.focus();
      }
    };
  }, [open]);

  useEffect(() => {
    setSelectedIndex((index) => Math.min(index, Math.max(filteredCommands.length - 1, 0)));
  }, [filteredCommands.length]);

  if (!open) return null;

  const activate = (command) => {
    if (!command) return;
    if (command.type === 'nav') {
      onNavigate?.(command.id);
    } else {
      onAction?.(command.id);
    }
    onClose?.();
  };

  const handleKeyDown = (event) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      onClose?.();
      return;
    }
    // Piège de focus : la zone de recherche est le seul élément focalisable.
    if (event.key === 'Tab') {
      event.preventDefault();
      inputRef.current?.focus();
      return;
    }
    const count = filteredCommands.length;
    if (!count) return;
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setSelectedIndex((index) => (index + 1) % count);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setSelectedIndex((index) => (index - 1 + count) % count);
    } else if (event.key === 'Enter') {
      event.preventDefault();
      activate(filteredCommands[selectedIndex]);
    }
  };

  const activeCommand = filteredCommands[selectedIndex];

  return (
    <div className="palette-root">
      <div className="palette-backdrop" onClick={onClose} aria-hidden="true" />
      <div
        className="command-palette"
        role="dialog"
        aria-modal="true"
        aria-label="Palette de commandes"
        onKeyDown={handleKeyDown}
      >
        <div className="command-palette-search">
          <Search size={17} aria-hidden="true" />
          <input
            ref={inputRef}
            type="search"
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-commandes"
            aria-activedescendant={activeCommand ? optionId(activeCommand) : undefined}
            aria-label="Rechercher une vue ou une action"
            placeholder="Rechercher une vue ou une action…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            autoComplete="off"
          />
          <kbd>Échap</kbd>
        </div>

        <ul
          className="command-palette-results"
          id="palette-commandes"
          role="listbox"
          aria-label="Commandes disponibles"
        >
          {filteredCommands.map((command, index) => {
            const Icon = command.icon;
            const isSelected = index === selectedIndex;
            return (
              <li
                key={command.id}
                id={optionId(command)}
                className={`command-palette-option${isSelected ? ' is-selected' : ''}`}
                role="option"
                aria-selected={isSelected}
                onMouseEnter={() => setSelectedIndex(index)}
                onClick={() => activate(command)}
              >
                <Icon size={16} aria-hidden="true" />
                <span>{command.label}</span>
              </li>
            );
          })}
          {filteredCommands.length === 0 && (
            <li className="command-palette-empty" role="presentation">
              Aucun résultat pour « {query.trim()} »
            </li>
          )}
        </ul>

        <div className="command-palette-hint">
          ↑ ↓ pour naviguer · Entrée pour ouvrir · Échap pour fermer
        </div>
      </div>
    </div>
  );
}
