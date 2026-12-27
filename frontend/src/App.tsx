import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Shell } from "./components/layout/Shell";
import { OverviewPage } from "./pages/OverviewPage";
import { AgentsPage } from "./pages/AgentsPage";
import { AgentDetailPage } from "./pages/AgentDetailPage";
import { TasksPage } from "./pages/TasksPage";
import { TaskDetailPage } from "./pages/TaskDetailPage";
import { ReceiptsPage } from "./pages/ReceiptsPage";
import { TrustAnalyticsPage } from "./pages/TrustAnalyticsPage";
import { SecurityPage } from "./pages/SecurityPage";
import { HumanControlPage } from "./pages/HumanControlPage";
import { StoryPage } from "./pages/StoryPage";
import { SettingsPage } from "./pages/SettingsPage";
import { FirewallPage } from "./pages/FirewallPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { PassportsPage } from "./pages/PassportsPage";

export function App() {
  return (
    <BrowserRouter>
      <Shell>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/story" element={<StoryPage />} />
          <Route path="/firewall" element={<FirewallPage />} />
          <Route path="/incidents" element={<IncidentsPage />} />
          <Route path="/passports" element={<PassportsPage />} />
          <Route path="/agents" element={<AgentsPage />} />
          <Route path="/agents/:id" element={<AgentDetailPage />} />
          <Route path="/tasks" element={<TasksPage />} />
          <Route path="/tasks/:id" element={<TaskDetailPage />} />
          <Route path="/receipts" element={<ReceiptsPage />} />
          <Route path="/trust" element={<TrustAnalyticsPage />} />
          <Route path="/security" element={<SecurityPage />} />
          <Route path="/control" element={<HumanControlPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Shell>
    </BrowserRouter>
  );
}

export default App;

