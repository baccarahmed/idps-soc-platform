// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import CommandPalette from './CommandPalette';

afterEach(cleanup);

const renderPalette = (overrides = {}) => {
  const props = {
    open: true,
    onClose: vi.fn(),
    onNavigate: vi.fn(),
    onAction: vi.fn(),
    ...overrides,
  };
  render(<CommandPalette {...props} />);
  return props;
};

describe('CommandPalette', () => {
  it('affiche « Aucun résultat » sans planter ni proposer d’entrée fantôme', () => {
    const props = renderPalette();
    const input = screen.getByRole('combobox');

    fireEvent.change(input, { target: { value: 'requête-inexistante' } });

    expect(screen.getByText(/Aucun résultat/)).toBeTruthy();
    expect(screen.queryAllByRole('option')).toHaveLength(0);

    // Entrée sur une liste vide : aucune navigation, aucune exception.
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(props.onNavigate).not.toHaveBeenCalled();
    expect(props.onAction).not.toHaveBeenCalled();
  });

  it('propose chaque vue une seule fois, y compris les vues récemment ajoutées', () => {
    renderPalette();

    const labels = screen.getAllByRole('option').map((option) => option.textContent);
    expect(labels).toEqual([
      'Analyse du trafic',
      'Événements',
      'Santé des capteurs',
      'Éditeur de règles',
      'Indicateurs SOC',
      'Topologie réseau',
      'Indicateur de menace',
      'Simulation IA',
      'Réinitialiser la vue',
    ]);
    expect(new Set(labels).size).toBe(labels.length);
  });

  it('expose un dialogue modal et restaure le focus à la fermeture', () => {
    const trigger = document.createElement('button');
    document.body.appendChild(trigger);
    trigger.focus();

    const { rerender } = render(<CommandPalette open onClose={vi.fn()} />);
    expect(screen.getByRole('dialog').getAttribute('aria-modal')).toBe('true');
    expect(document.activeElement).toBe(screen.getByRole('combobox'));

    rerender(<CommandPalette open={false} onClose={vi.fn()} />);
    expect(document.activeElement).toBe(trigger);
    trigger.remove();
  });
});
