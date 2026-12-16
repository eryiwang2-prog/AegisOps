import { Component, type ErrorInfo, type ReactNode } from "react";
import { AppProvider } from "./state";
import Shell from "./Shell";

class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="flex h-full min-h-screen flex-col items-center justify-center gap-2 bg-[#eef2f8] p-6 text-[#1a1c1e]">
          <div className="text-[16px] font-semibold">控制台未能渲染</div>
          <p className="max-w-[520px] text-center text-[13px] leading-5 text-[#5f6368]">
            {this.state.error.message || "前端在恢复数据库状态时出错。刷新页面，或检查 /api/health。"}
          </p>
          <button
            type="button"
            className="mt-2 rounded-lg border border-[#e3e8ef] bg-white px-3 py-1.5 text-[13px]"
            onClick={() => this.setState({ error: null })}
          >
            重试
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

export default function App() {
  return (
    <ErrorBoundary>
      <AppProvider>
        <Shell />
      </AppProvider>
    </ErrorBoundary>
  );
}
