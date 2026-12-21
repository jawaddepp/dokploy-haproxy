import { useState } from "react";
import { Label } from "~/components/ui/label";
import { Switch } from "~/components/ui/switch";

export const ToggleAutoCheckUpdates = ({ disabled }: { disabled: boolean }) => {
	const [enabled, setEnabled] = useState<boolean>(() => {
		if (typeof window === "undefined") return false;
		try {
			return window.localStorage.getItem("enableAutoCheckUpdates") === "true";
		} catch {
			return false;
		}
	});

	const handleToggle = (checked: boolean) => {
		setEnabled(checked);
		if (typeof window === "undefined") return;
		try {
			window.localStorage.setItem("enableAutoCheckUpdates", String(checked));
		} catch {}
	};

	return (
		<div className="flex items-center gap-4">
			<Switch
				checked={enabled}
				onCheckedChange={handleToggle}
				id="autoCheckUpdatesToggle"
				disabled={disabled}
			/>
			<Label className="text-primary" htmlFor="autoCheckUpdatesToggle">
				Automatically check for new updates
			</Label>
		</div>
	);
};
