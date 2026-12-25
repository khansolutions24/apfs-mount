//! Kleiner Cache mit zwei Generationen.
//!
//! Ist die junge Generation voll, wird sie zur alten und die bisherige alte
//! verworfen. Wer in der alten noch gebraucht wird, rückt beim Zugriff wieder
//! auf. Das hält Häufiges im Speicher und kostet pro Zugriff nur ein Nachsehen.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;

pub struct Cache<K, V> {
    state: Mutex<State<K, V>>,
    /// Höchstgewicht einer Generation.
    capacity: usize,
}

struct State<K, V> {
    young: HashMap<K, (V, usize)>,
    old: HashMap<K, (V, usize)>,
    weight: usize,
}

impl<K: Eq + Hash, V: Clone> Cache<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(State {
                young: HashMap::new(),
                old: HashMap::new(),
                weight: 0,
            }),
            capacity,
        }
    }

    pub fn get(&self, key: &K) -> Option<V> {
        let mut state = self.lock();
        if let Some((value, _)) = state.young.get(key) {
            return Some(value.clone());
        }
        let (key, (value, weight)) = state.old.remove_entry(key)?;
        self.put(&mut state, key, value.clone(), weight);
        Some(value)
    }

    pub fn insert(&self, key: K, value: V, weight: usize) {
        self.put(&mut self.lock(), key, value, weight);
    }

    fn put(&self, state: &mut State<K, V>, key: K, value: V, weight: usize) {
        if state.weight + weight > self.capacity {
            state.old = std::mem::take(&mut state.young);
            state.weight = 0;
        }
        let replaced = state.young.insert(key, (value, weight));
        state.weight += weight;
        state.weight -= replaced.map_or(0, |(_, w)| w);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State<K, V>> {
        // Unter der Sperre läuft kein Code, der abbrechen kann.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::Cache;

    #[test]
    fn keeps_what_is_used_and_drops_the_rest() {
        let cache = Cache::new(4);
        cache.insert(0, "oft", 1);
        for i in 1..100 {
            cache.insert(i, "selten", 1);
            assert_eq!(cache.get(&0), Some("oft"));
        }
        assert_eq!(cache.get(&1), None);
    }
}
