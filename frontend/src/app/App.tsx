import { BrowserRouter, Route, Routes } from 'react-router';
import { AuthProvider } from '../features/auth/AuthProvider';
import { RequireAuth } from '../features/auth/RequireAuth';
import { HomePage } from '../features/home/HomePage';
import { PublicWorkflowDetailPage } from '../features/workflows/pages/PublicWorkflowDetailPage';
import { PublicWorkflowListPage } from '../features/workflows/pages/PublicWorkflowListPage';
import { WorkflowDetailPage } from '../features/workflows/pages/WorkflowDetailPage';
import { WorkflowListPage } from '../features/workflows/pages/WorkflowListPage';
import { WorkflowUploadPage } from '../features/workflows/pages/WorkflowUploadPage';
import { Layout } from './Layout';
import { NotFoundPage } from './NotFoundPage';

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<HomePage />} />
            <Route element={<RequireAuth />}>
              <Route path="my" element={<WorkflowListPage />} />
              <Route path="my/new" element={<WorkflowUploadPage />} />
              <Route path="my/:workflowId" element={<WorkflowDetailPage />} />
            </Route>
            {/* Public: anyone may read these. Only the download needs a login. */}
            <Route path="workflows" element={<PublicWorkflowListPage />} />
            <Route
              path="workflows/:workflowId"
              element={<PublicWorkflowDetailPage />}
            />
            <Route
              path="workflows/:workflowId/versions/:versionId"
              element={<PublicWorkflowDetailPage />}
            />
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
