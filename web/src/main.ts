import { mount } from 'svelte';
import { theme } from './lib/theme.svelte';
import './app.css';
import App from './App.svelte';

theme.init();
mount(App, { target: document.getElementById('app')! });
