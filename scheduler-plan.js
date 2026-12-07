"use strict";

function encodePhonePlan(tasks, fadeSeconds) {
    if (!tasks.length || tasks.length > 40) {
        throw new Error("二维码需要包含 1–40 条定时。");
    }
    const data = [tasks.length];
    const brightness = value => {
        if (!Number.isInteger(value) || value < 0 || value > 100) {
            throw new Error("亮度必须是 0–100% 的整数。");
        }
        return value;
    };
    const occupiedDays = new Map();
    for (const task of tasks) {
        if (!Number.isInteger(task.time) || task.time < 0 || task.time >= 1440
            || !task.days.length || task.days.some(day => !Number.isInteger(day) || day < 0 || day > 6)) {
            throw new Error("方案中有无效的时间或星期。");
        }
        const days = task.days.reduce((mask, day) => mask | (1 << day), 0);
        if ((occupiedDays.get(task.time) || 0) & days) {
            throw new Error("同一天同一时间有多条定时，请先处理冲突。");
        }
        occupiedDays.set(task.time, (occupiedDays.get(task.time) || 0) | days);
        const fields = task.fields;
        const power = "sw" in fields;
        const master = "total" in fields;
        const channels = "ch" in fields;
        const fade = "fade" in fields;
        if ((!power && !master && !channels) || (channels && Number(power) + Number(master) + Number(fade) > 1)) {
            throw new Error("方案中有不支持的动作组合，请检查发送清单。");
        }
        if (power && typeof fields.sw !== "boolean") throw new Error("无效的开关值。");
        const flags = Number(power) | (Number(master) << 1) | (Number(channels) << 2) | (Number(fade) << 3);
        data.push(days, Math.floor(task.time / 60), task.time % 60, 0, flags);
        if (power) data.push(Number(fields.sw));
        if (master) data.push(brightness(fields.total));
        if (channels) {
            if (!Array.isArray(fields.ch) || fields.ch.length !== 4) throw new Error("需要四路亮度值。");
            data.push(...fields.ch.map(brightness));
        }
        if (fade) data.push(phoneFadeCode(fadeSeconds(fields.fade)));
    }
    return "KLR1:" + btoa(String.fromCharCode(...data)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function phoneFadeCode(seconds) {
    const milliseconds = Math.round(seconds * 1000);
    const scales = [[0, 100], [7, 1000], [3, 30000], [4, 600000]];
    if (Number.isFinite(seconds) && Math.abs(seconds * 1000 - milliseconds) < 0.00001) {
        for (let code = 0; code < 255; code++) {
            const [offset, step] = scales[code >> 6];
            if ((offset + (code & 63)) * step === milliseconds) return code;
        }
    }
    throw new Error("灯具无法表示 " + seconds + " 秒渐变，请调整发送清单。");
}
